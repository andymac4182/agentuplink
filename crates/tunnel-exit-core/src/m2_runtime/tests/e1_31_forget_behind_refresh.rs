//! Task row E1-31: the owner's `STREAM_FORGET` for a stream that still holds
//! relay input behind an authorization refresh the owner never answered.
//!
//! The owner publishes a stream's `STREAM_FORGET` as soon as the stream's own
//! close makes it provable (docs/protocol.md, "OPEN retry horizon"): both
//! terminals and the final ACKs.  An outstanding `AUTHORIZATION_CHALLENGE` is
//! no part of that proof, and the challenge's answer and the FORGET are
//! independent messages, so the FORGET can arrive first -- or alone, when the
//! challenge reaches the owner after it reclaimed the stream.
//!
//! Every case here runs the connector actor against a scripted owner: the
//! owner side is a real `StreamState`, every frame crosses in its wire
//! encoding through `handle_carrier_message`, every control message through
//! `handle_control`, and the FORGET's evidence is the scripted owner's own
//! sequence snapshot, published only under the relay's rule
//! (`owner_stream_forget_state` in the relay actor).
use super::*;

const STREAM: u64 = 7;
const WINDOW: u64 = 64 * 1024;
const OPERATION: &str = "operation";
const LATE_REQUEST_BYTES: &[u8] = b"late request bytes";

struct Fixture {
    actor: M2Actor,
    key: CarrierKey,
    carrier: mpsc::Receiver<CarrierCommand>,
    control: mpsc::Receiver<crate::QueuedMessage>,
    /// The scripted owner's sequence state for the stream.
    owner: StreamState,
    /// FIN and RESET frames the connector put on the carrier, in order.
    connector_terminals: Vec<FrameKind>,
    /// Every DATA, FIN and RESET the connector put on the carrier, in order.
    connector_frames: Vec<(FrameKind, Vec<u8>)>,
    barriers: usize,
}

impl Fixture {
    /// One stream, confirmed, its grant close enough to its deadline that
    /// the next refresh pass re-challenges it.
    fn new(http: bool) -> Self {
        let (mut actor, key, carrier, control) = test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        let mut stream = test_stream();
        stream.sequence = StreamState::new(STREAM, WINDOW).expect("connector sequence");
        if http {
            let (notifier, _signal) = tunnel_http_bridge::reset_signal_pair();
            stream.operation = HTTP_FORWARD_OPERATION.to_owned();
            stream.http = Some(m2_http::DeviceHttpState::new(
                notifier,
                WINDOW,
                tunnel_http_bridge::PauseController::new(false),
                None,
            ));
        }
        stream
            .auth
            .transition(AuthEvent::Confirm)
            .expect("the OPEN's challenge was confirmed");
        let now = Instant::now();
        let wall = SystemTime::now();
        // Inside the refresh margin, not expired.
        stream.auth.deadline =
            DualDeadline::new(now, wall, Duration::from_secs(1)).expect("grant deadline");
        stream.auth.operation_deadline =
            DualDeadline::new(now, wall, Duration::from_secs(60)).expect("operation deadline");
        actor.streams.insert(STREAM, stream);
        Self {
            actor,
            key,
            carrier,
            control,
            owner: StreamState::new(STREAM, WINDOW).expect("owner sequence"),
            connector_terminals: Vec::new(),
            connector_frames: Vec::new(),
            barriers: 0,
        }
    }

    fn stream(&self) -> &M2Stream {
        &self.actor.streams[&STREAM]
    }

    /// A filesystem stream: the raw-stream state of an HTTP exchange plus
    /// the authority its exporter reads before every host call. Returns
    /// that authority as the exporter holds it.
    fn filesystem() -> (Self, TestStreamAuthorityHandle) {
        let mut fixture = Self::new(true);
        let authority = std::sync::Arc::new(TestStreamAuthority::new(1));
        let stream = fixture.actor.streams.get_mut(&STREAM).expect("stream");
        stream.operation = FS_STREAM_OPERATION.to_owned();
        stream.stream_authority =
            Some(std::sync::Arc::clone(&authority)
                as std::sync::Arc<dyn crate::StreamAuthorityHandle>);
        (fixture, TestStreamAuthorityHandle(authority))
    }

    /// Control messages the connector queued since the last look.
    fn connector_controls(&mut self) -> Vec<ControlMessage> {
        let mut messages = Vec::new();
        while let Ok(queued) = self.control.try_recv() {
            if let Message::Text(text) = &queued.message {
                messages.push(decode_control(text.as_bytes()).expect("control decodes"));
            }
        }
        messages
    }

    /// The connector's periodic refresh pass.  Returns the challenge it put
    /// on the control socket, if it sent one.
    async fn refresh(&mut self) -> Option<AuthorizationChallenge> {
        self.actor
            .refresh_authorizations()
            .await
            .expect("the refresh pass");
        let mut challenge = None;
        while let Ok(queued) = self.control.try_recv() {
            if let Message::Text(text) = &queued.message
                && let Ok(ControlMessage::AuthorizationChallenge(sent)) =
                    decode_control(text.as_bytes())
            {
                challenge = Some(sent);
            }
        }
        challenge
    }

    /// The outstanding challenge's deadline passes.
    fn expire_challenge(&mut self) {
        let past = Instant::now()
            .checked_sub(Duration::from_secs(1))
            .expect("a past instant");
        self.actor
            .streams
            .get_mut(&STREAM)
            .expect("stream")
            .auth
            .deadline = DualDeadline::new(
            past,
            SystemTime::now() - Duration::from_secs(1),
            Duration::from_millis(1),
        )
        .expect("an expired deadline");
    }

    /// Start a refresh and prove the challenge is really outstanding.
    async fn outstanding_challenge(&mut self) -> AuthorizationChallenge {
        let challenge = self
            .refresh()
            .await
            .expect("the control: a refresh challenge was sent");
        assert_eq!(challenge.stream_id, STREAM);
        assert!(self.stream().auth.refreshing());
        challenge
    }

    /// Everything the connector queued for the carrier reaches the owner.
    fn owner_reads(&mut self) {
        while let Ok(command) = self.carrier.try_recv() {
            match command {
                CarrierCommand::Frame(queued) => {
                    let frame = Frame::decode(&queued.bytes).expect("connector frame decodes");
                    if matches!(frame.kind, FrameKind::Fin | FrameKind::Reset) {
                        self.connector_terminals.push(frame.kind);
                    }
                    if matches!(
                        frame.kind,
                        FrameKind::Data | FrameKind::Fin | FrameKind::Reset
                    ) {
                        self.connector_frames
                            .push((frame.kind, frame.payload.clone()));
                    }
                    self.owner
                        .receive_frame(Direction::ConnectorToRelay, &frame)
                        .expect("the owner accepts the connector's frame");
                    for ready in self.owner.ready_frames(Direction::ConnectorToRelay) {
                        self.owner
                            .mark_delivered(Direction::ConnectorToRelay, ready.sequence)
                            .expect("the owner delivers in order");
                    }
                }
                CarrierCommand::Barrier => self.barriers += 1,
                CarrierCommand::Close(_) => panic!("the connector closed its carrier"),
            }
        }
    }

    fn owner_cursor(&self) -> (u64, u64) {
        (
            self.owner
                .direction(Direction::RelayToConnector)
                .last_emitted()
                + 1,
            self.owner
                .direction(Direction::ConnectorToRelay)
                .recv_contiguous(),
        )
    }

    /// The owner sends one sequenced frame; the connector reads it off the
    /// data socket in its wire encoding.
    async fn owner_sends(&mut self, frame: Frame) -> Result<(), ClientError> {
        self.owner
            .send_frame(Direction::RelayToConnector, &frame)
            .expect("the owner's frame is in sequence and within credit");
        self.actor
            .handle_carrier_message(
                self.key.clone(),
                Message::Binary(frame.encode().expect("frame encodes").into()),
            )
            .await
    }

    async fn owner_data(&mut self, payload: Vec<u8>) {
        self.owner_reads();
        let (sequence, ack) = self.owner_cursor();
        self.owner_sends(Frame::data(1, 1, STREAM, sequence, ack, payload))
            .await
            .expect("the owner's DATA is taken");
    }

    async fn owner_fin(&mut self) {
        self.owner_reads();
        let (sequence, ack) = self.owner_cursor();
        self.owner_sends(Frame::fin(1, 1, STREAM, sequence, ack))
            .await
            .expect("the owner's FIN is taken");
    }

    async fn owner_reset(&mut self) {
        self.owner_reads();
        let (sequence, ack) = self.owner_cursor();
        self.owner_sends(Frame::reset(
            1,
            1,
            STREAM,
            sequence,
            ack,
            tunnel_protocol::reset_reason::CANCELLED,
        ))
        .await
        .expect("the owner's RESET is taken");
    }

    /// The owner's final data-channel ACK of everything the connector sent.
    async fn owner_acks(&mut self) {
        self.owner_reads();
        let (_, ack) = self.owner_cursor();
        let frame = Frame::ack(1, 1, STREAM, ack);
        self.actor
            .handle_carrier_message(
                self.key.clone(),
                Message::Binary(frame.encode().expect("ACK encodes").into()),
            )
            .await
            .expect("the owner's ACK is taken");
    }

    /// The handler finishes its response (the bridge's own request).
    async fn response_completes(&mut self, body: &[u8]) {
        if !body.is_empty() {
            let (reply, _written) = oneshot::channel();
            self.actor
                .handle_http_request(crate::http_forward::HttpActorRequest::Write {
                    stream_id: STREAM,
                    data: body.to_vec(),
                    fin: false,
                    reply,
                })
                .await
                .expect("the response body is written");
        }
        let (reply, finished) = oneshot::channel();
        self.actor
            .handle_http_request(crate::http_forward::HttpActorRequest::Finish {
                stream_id: STREAM,
                reply,
            })
            .await
            .expect("the response is finished");
        assert_eq!(finished.await, Ok(true), "the response FIN was sequenced");
    }

    /// The `STREAM_FORGET` the owner publishes, under the relay's own rule:
    /// both terminals in authoritative sequence state, its terminal
    /// acknowledged, the connector's terminal received and delivered, and
    /// nothing retained for replay.  A pending challenge is no part of it.
    fn owner_forget(&mut self) -> tunnel_protocol::rotation_control::StreamForget {
        self.owner_reads();
        let snapshot = self.owner.snapshot();
        let sent = snapshot.direction(Direction::RelayToConnector);
        let received = snapshot.direction(Direction::ConnectorToRelay);
        assert!(
            sent.send_terminal.is_some()
                && sent.send_terminal_sequence == Some(sent.last_emitted)
                && sent.peer_acked == sent.last_emitted
                && sent.replay_floor.is_none()
                && sent.replay_bytes == 0
                && received.receive_terminal.is_some()
                && received.receive_terminal_sequence == Some(received.recv_contiguous)
                && received.recv_contiguous == received.delivered_contiguous
                && received.reorder_frames == 0,
            "the control: the owner's own rule lets it publish STREAM_FORGET: {sent:?} {received:?}"
        );
        tunnel_protocol::rotation_control::StreamForget {
            message_id: "forget".to_owned(),
            reply_to: String::new(),
            session_id: "session".to_owned(),
            epoch: 1,
            stream_id: STREAM,
            operation_id: OPERATION.to_owned(),
            direction: Direction::RelayToConnector,
            final_state: ResumeDirectionState::from_sequence_snapshot(STREAM, sent)
                .expect("the owner's sender snapshot encodes"),
        }
    }

    async fn forget(&mut self) -> Result<(), ClientError> {
        let forget = self.owner_forget();
        self.actor
            .handle_control(ControlMessage::StreamForget(forget))
            .await
    }

    /// The FORGET's carrier barrier drains; the stream is reclaimed.
    fn reclaim(&mut self) {
        self.owner_reads();
        assert!(self.barriers > 0, "the FORGET queued its carrier barrier");
        let key = self.key.clone();
        self.actor
            .handle_barrier_complete(&key)
            .expect("the barrier completes");
        assert!(
            !self.actor.streams.contains_key(&STREAM),
            "the stream is reclaimed"
        );
        assert!(self.actor.pending_forgets.is_empty());
        assert_eq!(self.actor.forgotten_stream_through, STREAM);
    }

    /// The session is still usable: a second stream's frame is taken.
    async fn session_survives(&mut self) {
        let mut other = test_stream();
        other.sequence = StreamState::new(STREAM + 2, WINDOW).expect("second stream");
        other
            .auth
            .transition(AuthEvent::Confirm)
            .expect("second stream confirmed");
        let long = DualDeadline::new(Instant::now(), SystemTime::now(), Duration::from_secs(60))
            .expect("deadline");
        other.auth.deadline = long;
        other.auth.operation_deadline = long;
        other.operation = "echo".to_owned();
        self.actor.streams.insert(STREAM + 2, other);
        let frame = Frame::data(1, 1, STREAM + 2, 1, 0, vec![0x2a]);
        self.actor
            .handle_carrier_message(
                self.key.clone(),
                Message::Binary(frame.encode().expect("frame encodes").into()),
            )
            .await
            .expect("the session still takes another stream's frame");
    }

    fn answer_stream_closed(&self, challenge: &AuthorizationChallenge) -> ControlMessage {
        ControlMessage::AuthorizationInvalidated(AuthorizationInvalidated::new(
            "answer",
            "session",
            1,
            STREAM,
            challenge.challenge_id.clone(),
            challenge.grant_revision,
            tunnel_protocol::control::AUTHORIZATION_INVALIDATED_STREAM_CLOSED,
        ))
    }

    fn answer_confirmed(&self, challenge: &AuthorizationChallenge) -> ControlMessage {
        ControlMessage::AuthorizationConfirmed(AuthorizationConfirmed::new(
            "answer",
            challenge.message_id.clone(),
            "session",
            1,
            STREAM,
            challenge.challenge_id.clone(),
            challenge.nonce.clone(),
            challenge.permission_digest.clone(),
            challenge.grant_revision,
            2_000,
        ))
    }
}

fn is_adapter_debt(error: &ClientError) -> bool {
    matches!(error, ClientError::Protocol(message)
        if message == "STREAM_FORGET before local adapter input debt drained")
}

/// What the request direction still carries when the owner closes it.
#[derive(Clone, Copy, Debug)]
enum Upload {
    /// Only the request FIN.
    Fin,
    /// Request bytes the handler never read, then the FIN.
    BodyThenFin,
}

/// An HTTP exchange whose response is complete, a refresh challenge
/// outstanding, and the owner's request close buffered behind it.  Returns
/// the fixture at the instant the owner can publish its FORGET.
async fn http_close_behind_refresh(upload: Upload) -> (Fixture, AuthorizationChallenge) {
    let mut fixture = Fixture::new(true);
    fixture.response_completes(b"response").await;
    let challenge = fixture.outstanding_challenge().await;
    if matches!(upload, Upload::BodyThenFin) {
        fixture.owner_data(LATE_REQUEST_BYTES.to_vec()).await;
    }
    fixture.owner_fin().await;
    let stream = fixture.stream();
    assert!(
        matches!(stream.pending.back(), Some(BufferedInput::Fin)),
        "the control: the request FIN is buffered behind the refresh"
    );
    assert_eq!(
        stream.pending.len(),
        match upload {
            Upload::Fin => 1,
            Upload::BodyThenFin => 2,
        }
    );
    assert!(stream.auth.refreshing(), "the challenge is unanswered");
    (fixture, challenge)
}

async fn assert_reclaimed_without_a_reset(mut fixture: Fixture, case: &str) {
    assert!(
        fixture.stream().pending.is_empty() && fixture.stream().pending_bytes == 0,
        "{case}: nothing is held for a confirmation that cannot matter"
    );
    fixture.reclaim();
    assert_eq!(
        fixture.connector_terminals,
        [FrameKind::Fin],
        "{case}: the complete response's FIN is the stream's only terminal"
    );
    assert_eq!(
        fixture.actor.auth_expired_streams, 0,
        "{case}: a complete response is no authorization lapse"
    );
    fixture.session_survives().await;
}

/// The row itself.  The response is complete, the request FIN is buffered
/// behind a refresh challenge, and the owner -- holding both FINs and the
/// final ACKs -- publishes STREAM_FORGET without answering the challenge.
/// One stream's race must not end the device session.
#[tokio::test]
async fn e1_31_a_forget_with_the_request_fin_behind_an_unanswered_refresh_keeps_the_session() {
    for upload in [Upload::Fin, Upload::BodyThenFin] {
        let case = format!("{upload:?}");
        let (mut fixture, _challenge) = http_close_behind_refresh(upload).await;
        if let Err(error) = fixture.forget().await {
            panic!(
                "{case}: the owner's FORGET ended the session: {error:?} (adapter debt: {})",
                is_adapter_debt(&error)
            );
        }
        assert!(
            fixture.stream().auth.invalidated(),
            "{case}: nothing further is dispatched or refreshed"
        );
        assert_reclaimed_without_a_reset(fixture, &case).await;
    }
}

/// The same close with the refused challenge's deadline passing before the
/// FORGET is read: a settled exchange is not expired, so the expiry pass
/// must not be what the FORGET depends on.
#[tokio::test]
async fn e1_31_a_forget_after_the_unanswered_challenge_deadline_keeps_the_session() {
    let (mut fixture, _challenge) = http_close_behind_refresh(Upload::Fin).await;
    fixture.expire_challenge();
    assert!(
        fixture.refresh().await.is_none(),
        "a settled exchange is not re-challenged"
    );
    fixture
        .forget()
        .await
        .expect("the owner's FORGET is accepted");
    assert_reclaimed_without_a_reset(fixture, "deadline passed").await;
}

/// The answer and the FORGET in every order the owner can produce.  Before
/// the FORGET the answer is either the refusal `stream closed` (the relay's
/// stream was already terminal) or a confirmation; after it, the same
/// answers arrive late, while the barrier is pending or once the stream is
/// gone.  No order may end the session, send a RESET after the response FIN
/// or count a lapse.
#[tokio::test]
async fn e1_31_the_refresh_answer_and_the_forget_commute() {
    #[derive(Clone, Copy, Debug)]
    enum Answer {
        StreamClosed,
        Confirmed,
    }
    #[derive(Clone, Copy, Debug)]
    enum Order {
        AnswerThenForget,
        ForgetThenAnswer,
        ForgetReclaimThenAnswer,
    }
    let cases = [Upload::Fin, Upload::BodyThenFin]
        .into_iter()
        .flat_map(|upload| {
            [Answer::StreamClosed, Answer::Confirmed]
                .into_iter()
                .map(move |answer| (upload, answer))
        });
    for (upload, answer) in cases {
        // Request bytes the handler holds, delivered by a confirmation.
        let delivered = |fixture: &Fixture| {
            fixture
                .stream()
                .http
                .as_deref()
                .map_or(0, m2_http::DeviceHttpState::retained_bytes)
        };
        let body = match upload {
            Upload::Fin => 0,
            Upload::BodyThenFin => LATE_REQUEST_BYTES.len(),
        };
        for order in [
            Order::AnswerThenForget,
            Order::ForgetThenAnswer,
            Order::ForgetReclaimThenAnswer,
        ] {
            let case = format!("{upload:?} {answer:?} {order:?}");
            let (mut fixture, challenge) = http_close_behind_refresh(upload).await;
            let message = match answer {
                Answer::StreamClosed => fixture.answer_stream_closed(&challenge),
                Answer::Confirmed => fixture.answer_confirmed(&challenge),
            };
            match order {
                Order::AnswerThenForget => {
                    fixture
                        .actor
                        .handle_control(message)
                        .await
                        .unwrap_or_else(|error| panic!("{case}: answer: {error:?}"));
                    // A relay that confirms a refresh for a cleanly closed
                    // stream (task row E1-27) makes this a legal order: the
                    // withheld request is dispatched in order, bytes then FIN.
                    match answer {
                        Answer::Confirmed => {
                            assert_eq!(
                                delivered(&fixture),
                                body,
                                "{case}: the withheld request bytes reach the handler"
                            );
                            assert!(
                                fixture.stream().input.fin(),
                                "{case}: a confirmed refresh dispatches the request FIN"
                            );
                            assert!(fixture.stream().auth.is_current(), "{case}");
                        }
                        Answer::StreamClosed => {
                            assert_eq!(delivered(&fixture), 0, "{case}");
                            assert!(!fixture.stream().input.fin(), "{case}");
                        }
                    }
                    fixture
                        .forget()
                        .await
                        .unwrap_or_else(|error| panic!("{case}: forget: {error:?}"));
                }
                Order::ForgetThenAnswer => {
                    fixture
                        .forget()
                        .await
                        .unwrap_or_else(|error| panic!("{case}: forget: {error:?}"));
                    fixture
                        .actor
                        .handle_control(message)
                        .await
                        .unwrap_or_else(|error| panic!("{case}: late answer: {error:?}"));
                    assert!(
                        !fixture.stream().input.fin() && delivered(&fixture) == 0,
                        "{case}: nothing is dispatched to a stream the owner has forgotten"
                    );
                    assert!(
                        fixture.stream().auth.invalidated(),
                        "{case}: a late confirmation does not revive the authorization"
                    );
                }
                Order::ForgetReclaimThenAnswer => {
                    fixture
                        .forget()
                        .await
                        .unwrap_or_else(|error| panic!("{case}: forget: {error:?}"));
                    fixture.reclaim();
                    fixture
                        .actor
                        .handle_control(message)
                        .await
                        .unwrap_or_else(|error| panic!("{case}: answer after reclaim: {error:?}"));
                    fixture.owner_reads();
                    assert_eq!(fixture.connector_terminals, [FrameKind::Fin], "{case}");
                    assert_eq!(fixture.actor.auth_expired_streams, 0, "{case}");
                    fixture.session_survives().await;
                    continue;
                }
            }
            assert_reclaimed_without_a_reset(fixture, &case).await;
        }
    }
}

/// The owner RESETs the request direction instead of closing it, with
/// request bytes buffered behind the refresh.  The RESET discards them
/// (task row M6-C296), so the FORGET that follows finds nothing held.
#[tokio::test]
async fn e1_31_a_forget_after_an_owner_reset_behind_an_unanswered_refresh_keeps_the_session() {
    let mut fixture = Fixture::new(true);
    fixture.response_completes(b"response").await;
    let _challenge = fixture.outstanding_challenge().await;
    fixture.owner_data(b"late request bytes".to_vec()).await;
    assert_eq!(fixture.stream().pending.len(), 1, "the control: buffered");
    fixture.owner_reset().await;
    assert!(fixture.stream().pending.is_empty());
    fixture
        .forget()
        .await
        .expect("the owner's FORGET is accepted");
    fixture.reclaim();
    assert_eq!(
        fixture.connector_terminals,
        [FrameKind::Fin],
        "the response FIN stays the connector's terminal"
    );
    fixture.session_survives().await;
}

/// The invariant the release leans on, pinned.  Input buffered behind a
/// challenge is released only by a FORGET whose own evidence already
/// proves both terminals.  A FORGET for a stream whose connector has not
/// ended its direction is still a protocol error, with the input kept: the
/// owner cannot hold the connector's terminal, so it broke its own rule.
#[tokio::test]
async fn e1_31_a_forget_before_the_connector_terminal_is_still_a_protocol_error() {
    let mut fixture = Fixture::new(true);
    let _challenge = fixture.outstanding_challenge().await;
    fixture.owner_fin().await;
    assert_eq!(fixture.stream().pending.len(), 1);
    fixture.owner_reads();
    assert!(
        fixture.connector_terminals.is_empty(),
        "the control: the response is still open"
    );
    let snapshot = fixture.owner.snapshot();
    let sent = snapshot.direction(Direction::RelayToConnector);
    let forget = tunnel_protocol::rotation_control::StreamForget {
        message_id: "forget".to_owned(),
        reply_to: String::new(),
        session_id: "session".to_owned(),
        epoch: 1,
        stream_id: STREAM,
        operation_id: OPERATION.to_owned(),
        direction: Direction::RelayToConnector,
        final_state: ResumeDirectionState::from_sequence_snapshot(STREAM, sent)
            .expect("the owner's sender snapshot encodes"),
    };
    let error = fixture
        .actor
        .handle_control(ControlMessage::StreamForget(forget))
        .await
        .expect_err("a FORGET without the connector's terminal contradicts its own proof");
    assert!(matches!(error, ClientError::Protocol(_)), "{error:?}");
    assert_eq!(
        fixture.stream().pending.len(),
        1,
        "an unproven FORGET releases nothing"
    );
    assert!(fixture.actor.pending_forgets.is_empty());
}

/// A neighbouring form of the same failure, with no challenge buffering
/// involved: a record stream ends while a record is partly reassembled.  A
/// record of the maximum size spans two DATA frames, and the connector reads
/// its control socket and runs its expiry pass between them, so a
/// revocation or an expiry can reset the stream with the first frame held;
/// the owner closing mid-record is the same state reached directly.  The
/// connector's terminal is a RESET in every case, so the truncated request
/// is never reported as complete, and the partial record -- which nothing
/// can complete or answer -- is freed when that RESET is queued.  Kept, it
/// was adapter input debt the owner's FORGET refused, ending the session.
#[tokio::test]
async fn e1_31_a_forget_after_a_stream_ended_inside_a_record_keeps_the_session() {
    #[derive(Clone, Copy, Debug)]
    enum End {
        OwnerFin,
        OwnerFinBehindRefresh,
        Revoked,
        Expired,
    }
    let mut ended = Vec::new();
    for end in [
        End::OwnerFin,
        End::OwnerFinBehindRefresh,
        End::Revoked,
        End::Expired,
    ] {
        let case = format!("{end:?}");
        let mut fixture = Fixture::new(false);
        // A record header promising eight bytes, and two of them.
        let mut partial = 8_u32.to_be_bytes().to_vec();
        partial.extend_from_slice(b"ab");
        fixture.owner_data(partial).await;
        assert!(
            fixture.stream().record_expected.is_some()
                || !fixture.stream().record_buffer.is_empty(),
            "{case}: the control: a record is partly reassembled"
        );
        match end {
            End::OwnerFin => fixture.owner_fin().await,
            End::OwnerFinBehindRefresh => {
                let challenge = fixture.outstanding_challenge().await;
                fixture.owner_fin().await;
                // The relay's answer for a stream it closed.
                let answer = fixture.answer_stream_closed(&challenge);
                fixture
                    .actor
                    .handle_control(answer)
                    .await
                    .expect("the refusal is handled");
            }
            End::Revoked => {
                let revoked =
                    ControlMessage::AuthorizationInvalidated(AuthorizationInvalidated::new(
                        "revoked",
                        "session",
                        1,
                        STREAM,
                        fixture.stream().auth.challenge_id.clone(),
                        fixture.stream().auth.grant_revision,
                        "authorization changed",
                    ));
                fixture
                    .actor
                    .handle_control(revoked)
                    .await
                    .expect("the revocation is handled");
                fixture.owner_reset().await;
            }
            End::Expired => {
                fixture.expire_challenge();
                assert!(fixture.refresh().await.is_none(), "{case}: expired");
                fixture.owner_reset().await;
            }
        }
        fixture.owner_acks().await;
        assert!(
            fixture.stream().output.reset(),
            "{case}: the control: the connector reset the stream"
        );
        assert!(
            fixture.stream().record_expected.is_none() && fixture.stream().record_buffer.is_empty(),
            "{case}: the partial record is freed at the RESET, not held for the FORGET"
        );
        assert!(
            fixture.stream().auth.invalidated(),
            "{case}: the reset stream has nothing left to authorize"
        );
        if let Err(error) = fixture.forget().await {
            // Every case is reported, not only the first.
            ended.push(format!("{case}: {error:?}"));
            continue;
        }
        fixture.reclaim();
        assert_eq!(
            fixture.connector_terminals,
            [FrameKind::Reset],
            "{case}: a truncated request is reset, never finished"
        );
        fixture.session_survives().await;
    }
    assert!(
        ended.is_empty(),
        "the owner's FORGET ended the session: {ended:#?}"
    );
}

/// A stream the connector reset for its own reason -- an oversized record,
/// a failed HTTP handler -- has nothing left to authorize.  Left current,
/// it was re-challenged by the next refresh pass and the owner's close was
/// buffered behind that challenge; the relay's `stream closed` answer then
/// counted an authorization lapse when it arrived before the owner's
/// FORGET and none when it arrived after (found by review of the E1-31
/// change).  The authorization now ends, uncounted, at the connector's own
/// RESET: no challenge follows it, the owner's later frames are dropped
/// rather than buffered, and an answer to a challenge already in flight
/// counts nothing in either order.  The stream's outcome is the RESET the
/// connector already sent.
#[tokio::test]
async fn e1_31_a_stream_the_connector_reset_counts_no_lapse_in_either_order() {
    #[derive(Clone, Copy, Debug)]
    enum Kind {
        Record,
        RecordThenLateRecord,
        Http,
        /// The handler fails with a refresh challenge already outstanding
        /// and request bytes buffered behind it.
        HttpDuringRefresh,
    }
    #[derive(Clone, Copy, Debug)]
    enum Order {
        AnswerThenForget,
        ForgetThenAnswer,
    }
    let mut wrong = Vec::new();
    for kind in [
        Kind::Record,
        Kind::RecordThenLateRecord,
        Kind::Http,
        Kind::HttpDuringRefresh,
    ] {
        for order in [Order::AnswerThenForget, Order::ForgetThenAnswer] {
            let case = format!("{kind:?} {order:?}");
            let mut fixture = Fixture::new(matches!(kind, Kind::Http | Kind::HttpDuringRefresh));
            let mut in_flight = None;
            if matches!(kind, Kind::HttpDuringRefresh) {
                in_flight = Some(fixture.outstanding_challenge().await);
                fixture.owner_data(b"request bytes".to_vec()).await;
                assert_eq!(fixture.stream().pending.len(), 1, "{case}: buffered");
            }
            match kind {
                Kind::Record | Kind::RecordThenLateRecord => {
                    let oversized = (M2_MAX_RECORD_BYTES as u32 + 1).to_be_bytes().to_vec();
                    fixture.owner_data(oversized).await;
                }
                Kind::Http | Kind::HttpDuringRefresh => {
                    let (reply, _done) = oneshot::channel();
                    fixture
                        .actor
                        .handle_http_request(crate::http_forward::HttpActorRequest::Reset {
                            stream_id: STREAM,
                            reason: tunnel_protocol::reset_reason::ADAPTER_FAILURE,
                            outcome: "failed",
                            code: "HANDLER_FAILED",
                            execution: "unknown",
                            reply,
                        })
                        .await
                        .expect("the handler's reset is taken");
                }
            }
            assert!(
                fixture.stream().output.reset(),
                "{case}: the control: the connector reset the stream itself"
            );
            assert!(
                fixture.stream().auth.invalidated()
                    && fixture.stream().pending.is_empty()
                    && fixture.stream().pending_bytes == 0,
                "{case}: a stream the connector reset has nothing left to authorize"
            );
            // The refresh pass that follows the RESET sends no challenge.
            let challenge = fixture.refresh().await.or(in_flight);
            if !matches!(kind, Kind::HttpDuringRefresh) && challenge.is_some() {
                wrong.push(format!("{case}: a reset stream was re-challenged"));
            }
            // The owner's frames were sent before it read the RESET.
            let (mut sequence, _) = fixture.owner_cursor();
            if matches!(kind, Kind::RecordThenLateRecord) {
                fixture
                    .owner_sends(Frame::data(1, 1, STREAM, sequence, 0, record(b"late")))
                    .await
                    .expect("the owner's record is taken");
                sequence += 1;
            }
            fixture
                .owner_sends(Frame::fin(1, 1, STREAM, sequence, 0))
                .await
                .expect("the owner's FIN is taken");
            fixture.owner_acks().await;
            let answer = ControlMessage::AuthorizationInvalidated(AuthorizationInvalidated::new(
                "answer",
                "session",
                1,
                STREAM,
                challenge.as_ref().map_or_else(
                    || fixture.stream().auth.challenge_id.clone(),
                    |challenge| challenge.challenge_id.clone(),
                ),
                fixture.stream().auth.grant_revision,
                tunnel_protocol::control::AUTHORIZATION_INVALIDATED_STREAM_CLOSED,
            ));
            let outcome = match order {
                Order::AnswerThenForget => match fixture.actor.handle_control(answer).await {
                    Ok(()) => fixture.forget().await,
                    Err(error) => Err(error),
                },
                Order::ForgetThenAnswer => match fixture.forget().await {
                    Ok(()) => fixture.actor.handle_control(answer).await,
                    Err(error) => Err(error),
                },
            };
            if let Err(error) = outcome {
                wrong.push(format!("{case}: the session ended: {error:?}"));
                continue;
            }
            assert!(fixture.stream().pending.is_empty(), "{case}");
            // A late confirmation and the challenge's deadline change
            // nothing either: no lapse, no challenge for a forgotten stream.
            let late = ControlMessage::AuthorizationConfirmed(AuthorizationConfirmed::new(
                "late",
                "challenge-message",
                "session",
                1,
                STREAM,
                fixture.stream().auth.challenge_id.clone(),
                fixture.stream().auth.nonce.clone(),
                fixture.stream().auth.permission_digest.clone(),
                fixture.stream().auth.grant_revision,
                2_000,
            ));
            if let Err(error) = fixture.actor.handle_control(late).await {
                wrong.push(format!("{case}: late confirmation: {error:?}"));
                continue;
            }
            fixture.expire_challenge();
            if fixture.refresh().await.is_some() {
                wrong.push(format!("{case}: a forgotten stream was re-challenged"));
            }
            fixture.reclaim();
            if fixture.actor.auth_expired_streams != 0
                || fixture.connector_terminals != [FrameKind::Reset]
            {
                wrong.push(format!(
                    "{case}: lapses={} terminals={:?} challenged={}",
                    fixture.actor.auth_expired_streams,
                    fixture.connector_terminals,
                    challenge.is_some()
                ));
            }
            fixture.session_survives().await;
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// The order task row E1-27 makes legal on a record stream: the consumer
/// writes records and closes inside a refresh round trip, the relay --
/// whose stream is then terminal -- confirms the refresh because the
/// authorization is still valid, and only then forgets the stream.  The
/// records withheld behind the challenge are dispatched in order under
/// that confirmation and the close is answered with FIN: no RESET, no
/// lapse, nothing dropped.
#[tokio::test]
async fn e1_31_a_confirmation_after_the_relay_close_dispatches_the_withheld_records_in_order() {
    let mut fixture = Fixture::new(false);
    let challenge = fixture.outstanding_challenge().await;
    fixture.owner_data(record(b"one")).await;
    fixture.owner_data(record(b"two")).await;
    fixture.owner_fin().await;
    assert_eq!(
        fixture.stream().pending.len(),
        3,
        "the control: two records and the FIN wait behind the refresh"
    );
    fixture.owner_reads();
    assert!(
        fixture.connector_frames.is_empty(),
        "the control: nothing is dispatched before the confirmation"
    );
    let confirmed = fixture.answer_confirmed(&challenge);
    fixture
        .actor
        .handle_control(confirmed)
        .await
        .expect("the confirmation is handled");
    fixture.owner_acks().await;
    let kinds = fixture
        .connector_frames
        .iter()
        .map(|(kind, _)| *kind)
        .collect::<Vec<_>>();
    assert_eq!(
        kinds,
        [FrameKind::Data, FrameKind::Data, FrameKind::Fin],
        "both records are answered, then the close"
    );
    let contains = |payload: &[u8], body: &[u8]| payload.windows(body.len()).any(|w| w == body);
    assert!(
        contains(&fixture.connector_frames[0].1, b"one")
            && contains(&fixture.connector_frames[1].1, b"two"),
        "the records are dispatched in the order they were withheld"
    );
    assert_eq!(fixture.actor.auth_expired_streams, 0);
    fixture
        .forget()
        .await
        .expect("the owner's FORGET is accepted");
    fixture.reclaim();
    fixture.session_survives().await;
}

/// The cross-channel race: the owner's FORGET overtakes its own final
/// data-channel ACK of the response FIN, with the request FIN still
/// buffered behind the unanswered challenge.  The buffered input is
/// released on the FORGET's evidence with only that ACK outstanding, the
/// proof is retained for its bounded window, and it completes when the ACK
/// arrives.
#[tokio::test]
async fn e1_31_a_forget_that_overtakes_the_owners_final_ack_releases_then_converges() {
    let mut fixture = forget_before_the_owners_final_ack().await;
    fixture.owner_acks().await;
    assert!(
        fixture
            .actor
            .pending_forgets
            .get(&STREAM)
            .is_some_and(|pending| !pending.proof.pending()),
        "the owner's ACK completes the retained proof"
    );
    assert_reclaimed_without_a_reset(fixture, "ACK after FORGET").await;
}

/// The same race when the ACK never arrives: the retained proof expires as
/// it does for any FORGET awaiting the owner's ACK -- the retryable
/// transport failure, with nothing reclaimed -- not as a protocol error.
#[tokio::test]
async fn e1_31_a_forget_whose_final_ack_never_arrives_expires_retryable() {
    let mut fixture = forget_before_the_owners_final_ack().await;
    fixture
        .actor
        .pending_forgets
        .get_mut(&STREAM)
        .expect("the proof is retained")
        .proof
        .set_awaited_deadline(Instant::now() - Duration::from_secs(35));
    let error = fixture
        .actor
        .retry_pending_forget_barriers()
        .expect_err("an expired proof ends the session");
    assert!(is_expired_forget_proof(&error), "{error:?}");
    assert!(error.retryable(), "{error:?}");
    assert!(fixture.actor.streams.contains_key(&STREAM));
    assert!(fixture.actor.pending_forgets.contains_key(&STREAM));
    assert_eq!(fixture.actor.forgotten_stream_through, 0);
}

/// An HTTP exchange whose owner FORGET has arrived before the owner's data
/// ACK of the response FIN, with the request FIN behind an unanswered
/// challenge.  Returns once the FORGET is retained awaiting that ACK.
async fn forget_before_the_owners_final_ack() -> Fixture {
    let mut fixture = Fixture::new(true);
    let _challenge = fixture.outstanding_challenge().await;
    // The owner closes the request before it has read any response frame,
    // so its FIN acknowledges nothing.
    fixture.owner_fin().await;
    assert_eq!(fixture.stream().pending.len(), 1, "the control: buffered");
    fixture.response_completes(b"").await;
    // The owner now holds both FINs and the connector's ACK of its own, and
    // publishes the FORGET; its ACK of the response FIN is still on the
    // data socket.
    let forget = fixture.owner_forget();
    let sender = fixture
        .stream()
        .sequence
        .direction(Direction::ConnectorToRelay);
    assert!(
        sender.peer_acked() < sender.last_emitted(),
        "the control: the owner's final ACK has not arrived"
    );
    fixture
        .actor
        .handle_control(ControlMessage::StreamForget(forget))
        .await
        .expect("a FORGET that overtakes the owner's ACK is retained, not refused");
    assert!(
        fixture.stream().pending.is_empty() && fixture.stream().auth.invalidated(),
        "the buffered input is released on the FORGET's evidence"
    );
    assert!(
        fixture
            .actor
            .pending_forgets
            .get(&STREAM)
            .is_some_and(|pending| pending.proof.pending()),
        "the control: the proof is retained awaiting the owner's ACK"
    );
    fixture
}

/// A filesystem stream's provider reads a `StreamAuthority` before every
/// host call, and the connector actor publishes each change of the stream's
/// authorization to it.  Wherever the runtime ends a filesystem stream's
/// authorization the provider must see it at the same instant: a filesystem
/// operation never continues under an authorization the runtime considers
/// ended.  The ends this change added or relies on are driven here, each
/// with a refresh challenge outstanding and in both arrival orders of the
/// relay's answer and the owner's FORGET.
#[derive(Debug)]
struct TestStreamAuthority {
    revision: std::sync::atomic::AtomicU64,
    fresh: std::sync::atomic::AtomicBool,
}

impl TestStreamAuthority {
    fn new(revision: u64) -> Self {
        Self {
            revision: std::sync::atomic::AtomicU64::new(revision),
            fresh: std::sync::atomic::AtomicBool::new(true),
        }
    }
}

impl crate::StreamAuthorityHandle for TestStreamAuthority {
    fn confirm(&self, revision: u64) {
        self.revision
            .store(revision, std::sync::atomic::Ordering::Release);
        self.fresh.store(true, std::sync::atomic::Ordering::Release);
    }

    fn invalidate(&self) {
        self.fresh
            .store(false, std::sync::atomic::Ordering::Release);
    }
}

#[derive(Clone, Debug)]
struct TestStreamAuthorityHandle(std::sync::Arc<TestStreamAuthority>);

struct TestAuthoritySnapshot {
    fresh: bool,
}

impl TestStreamAuthorityHandle {
    fn current(&self) -> TestAuthoritySnapshot {
        TestAuthoritySnapshot {
            fresh: self.0.fresh.load(std::sync::atomic::Ordering::Acquire),
        }
    }
}

#[tokio::test]
async fn e1_31_a_filesystem_stream_whose_authorization_ends_stops_its_provider() {
    #[derive(Clone, Copy, Debug)]
    enum End {
        /// The exchange fails and the connector resets the stream itself.
        OwnReset,
        /// The response is complete and the request FIN waits behind the
        /// refresh.
        CompleteResponse,
    }
    #[derive(Clone, Copy, Debug)]
    enum Order {
        AnswerThenForget,
        ForgetThenAnswer,
    }
    let mut wrong = Vec::new();
    for end in [End::OwnReset, End::CompleteResponse] {
        for order in [Order::AnswerThenForget, Order::ForgetThenAnswer] {
            let case = format!("{end:?} {order:?}");
            let (mut fixture, provider) = Fixture::filesystem();
            if matches!(end, End::CompleteResponse) {
                fixture.response_completes(b"reply").await;
            }
            let challenge = fixture.outstanding_challenge().await;
            fixture.owner_data(b"request bytes".to_vec()).await;
            assert_eq!(fixture.stream().pending.len(), 1, "{case}: buffered");
            assert!(
                provider.current().fresh,
                "{case}: the control: a refresh in flight leaves the provider authorized"
            );
            match end {
                End::OwnReset => {
                    let (reply, _done) = oneshot::channel();
                    fixture
                        .actor
                        .handle_http_request(crate::http_forward::HttpActorRequest::Reset {
                            stream_id: STREAM,
                            reason: tunnel_protocol::reset_reason::ADAPTER_FAILURE,
                            outcome: "failed",
                            code: "FS_EXCHANGE_FAILED",
                            execution: "unknown",
                            reply,
                        })
                        .await
                        .expect("the exchange's reset is taken");
                    // The ambiguous operation has its explicit outcome on
                    // control before the RESET.
                    let reported = fixture.connector_controls().into_iter().any(|message| {
                        matches!(message, ControlMessage::ResultStatus(status)
                            if status.stream_id == STREAM
                                && status
                                    .detail
                                    .as_ref()
                                    .is_some_and(|detail| detail.execution == "unknown"))
                    });
                    if !reported {
                        wrong.push(format!("{case}: no RESULT_STATUS with the execution"));
                    }
                    if !fixture.stream().auth.invalidated() {
                        wrong.push(format!("{case}: authorization still live after the RESET"));
                    }
                    if provider.current().fresh {
                        wrong.push(format!(
                            "{case}: the provider is still authorized after the connector's RESET"
                        ));
                    }
                    fixture.owner_reset().await;
                }
                End::CompleteResponse => fixture.owner_fin().await,
            }
            fixture.owner_acks().await;
            let answer = fixture.answer_stream_closed(&challenge);
            let first = match order {
                Order::AnswerThenForget => fixture.actor.handle_control(answer).await,
                Order::ForgetThenAnswer => fixture.forget().await,
            };
            if let Err(error) = first {
                wrong.push(format!("{case}: the session ended: {error:?}"));
                continue;
            }
            // Whichever arrived first ended the authorization.
            if !fixture.stream().auth.invalidated() || provider.current().fresh {
                wrong.push(format!(
                    "{case}: after the first of the two, invalidated={} provider fresh={}",
                    fixture.stream().auth.invalidated(),
                    provider.current().fresh
                ));
            }
            let answer = fixture.answer_stream_closed(&challenge);
            let second = match order {
                Order::AnswerThenForget => fixture.forget().await,
                Order::ForgetThenAnswer => fixture.actor.handle_control(answer).await,
            };
            if let Err(error) = second {
                wrong.push(format!("{case}: the session ended: {error:?}"));
                continue;
            }
            // A late confirmation must not re-authorize the provider.
            let late = fixture.answer_confirmed(&challenge);
            if let Err(error) = fixture.actor.handle_control(late).await {
                wrong.push(format!("{case}: late confirmation: {error:?}"));
                continue;
            }
            if provider.current().fresh {
                wrong.push(format!(
                    "{case}: a late confirmation re-authorized the provider"
                ));
            }
            fixture.reclaim();
            let expected = match end {
                End::OwnReset => FrameKind::Reset,
                End::CompleteResponse => FrameKind::Fin,
            };
            if fixture.actor.auth_expired_streams != 0 || fixture.connector_terminals != [expected]
            {
                wrong.push(format!(
                    "{case}: lapses={} terminals={:?}",
                    fixture.actor.auth_expired_streams, fixture.connector_terminals
                ));
            }
            fixture.session_survives().await;
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// The control for the test above: a confirmed refresh keeps a filesystem
/// stream's provider authorized and dispatches what was withheld.
#[tokio::test]
async fn e1_31_a_confirmed_refresh_keeps_a_filesystem_provider_authorized() {
    let (mut fixture, provider) = Fixture::filesystem();
    let challenge = fixture.outstanding_challenge().await;
    fixture.owner_data(b"request bytes".to_vec()).await;
    let confirmed = fixture.answer_confirmed(&challenge);
    fixture
        .actor
        .handle_control(confirmed)
        .await
        .expect("the confirmation is handled");
    assert!(fixture.stream().auth.is_current());
    assert!(provider.current().fresh);
    assert!(fixture.stream().pending.is_empty());
}

/// An owner CANCEL for an HTTP or filesystem exchange whose task has ended
/// but which is not settled -- the response FIN is sent, the request is
/// still open -- is answered here with RESET `CANCELLED`.  That RESET ends
/// the stream like any other the connector sends for its own reason: the
/// authorization ends with it, uncounted, a filesystem provider sees it,
/// input buffered behind a challenge is dropped, and no challenge follows.
/// Left current, the stream was re-challenged and the relay's `stream
/// closed` answer counted a lapse in one arrival order only (review of the
/// combined tree).
#[tokio::test]
async fn e1_31_a_cancel_of_an_ended_unsettled_exchange_counts_no_lapse_in_either_order() {
    #[derive(Clone, Copy, Debug)]
    enum Order {
        AnswerThenForget,
        ForgetThenAnswer,
    }
    let mut wrong = Vec::new();
    for filesystem in [false, true] {
        for during_refresh in [false, true] {
            for order in [Order::AnswerThenForget, Order::ForgetThenAnswer] {
                let case =
                    format!("filesystem={filesystem} during_refresh={during_refresh} {order:?}");
                let (mut fixture, provider) = if filesystem {
                    let (fixture, provider) = Fixture::filesystem();
                    (fixture, Some(provider))
                } else {
                    (Fixture::new(true), None)
                };
                fixture.response_completes(b"reply").await;
                let mut in_flight = None;
                if during_refresh {
                    in_flight = Some(fixture.outstanding_challenge().await);
                    fixture.owner_data(b"request bytes".to_vec()).await;
                    assert_eq!(fixture.stream().pending.len(), 1, "{case}: buffered");
                }
                assert!(
                    !fixture.actor.http_stream_settled(STREAM),
                    "{case}: the control: the request is still open"
                );
                fixture
                    .actor
                    .handle_control(ControlMessage::Cancel(Cancel::new(
                        "cancel", "session", 1, STREAM, OPERATION,
                    )))
                    .await
                    .expect("the CANCEL is taken");
                fixture.owner_reads();
                if fixture.connector_terminals != [FrameKind::Fin, FrameKind::Reset] {
                    wrong.push(format!(
                        "{case}: the control: terminals {:?}",
                        fixture.connector_terminals
                    ));
                    continue;
                }
                let stream = fixture.stream();
                if !stream.auth.invalidated() || !stream.pending.is_empty() {
                    wrong.push(format!(
                        "{case}: after the RESET invalidated={} held={}",
                        stream.auth.invalidated(),
                        stream.pending.len()
                    ));
                }
                if provider
                    .as_ref()
                    .is_some_and(|provider| provider.current().fresh)
                {
                    wrong.push(format!("{case}: the provider is still authorized"));
                }
                let challenge = fixture.refresh().await;
                if challenge.is_some() {
                    wrong.push(format!("{case}: a cancelled stream was re-challenged"));
                }
                let challenge = challenge.or(in_flight);
                // The owner closes its direction; sent before it read the RESET.
                let (sequence, _) = fixture.owner_cursor();
                fixture
                    .owner_sends(Frame::fin(1, 1, STREAM, sequence, 0))
                    .await
                    .expect("the owner's FIN is taken");
                fixture.owner_acks().await;
                let answer =
                    ControlMessage::AuthorizationInvalidated(AuthorizationInvalidated::new(
                        "answer",
                        "session",
                        1,
                        STREAM,
                        challenge.as_ref().map_or_else(
                            || fixture.stream().auth.challenge_id.clone(),
                            |challenge| challenge.challenge_id.clone(),
                        ),
                        fixture.stream().auth.grant_revision,
                        tunnel_protocol::control::AUTHORIZATION_INVALIDATED_STREAM_CLOSED,
                    ));
                let outcome = match order {
                    Order::AnswerThenForget => match fixture.actor.handle_control(answer).await {
                        Ok(()) => fixture.forget().await,
                        Err(error) => Err(error),
                    },
                    Order::ForgetThenAnswer => match fixture.forget().await {
                        Ok(()) => fixture.actor.handle_control(answer).await,
                        Err(error) => Err(error),
                    },
                };
                if let Err(error) = outcome {
                    wrong.push(format!("{case}: the session ended: {error:?}"));
                    continue;
                }
                fixture.reclaim();
                if fixture.actor.auth_expired_streams != 0
                    || fixture.connector_terminals != [FrameKind::Fin, FrameKind::Reset]
                {
                    wrong.push(format!(
                        "{case}: lapses={} terminals={:?}",
                        fixture.actor.auth_expired_streams, fixture.connector_terminals
                    ));
                }
                fixture.session_survives().await;
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
