//! Filler on a rotation candidate, with the actor driven directly and the
//! candidate on a real loopback socket. The whole session loop is covered in
//! `c240_actor_loop/candidate_warm.rs`.
use super::*;
use candidate_warm::WarmOrder;
use tunnel_protocol::{WarmHeader, WarmKind, WarmProgress, WarmRead, WarmReceiver};

/// A rate for which only the round limits end the ramp.
const FAST: u64 = 1 << 40;
/// The round trip that the peer simulates before each ACK.
const RTT: Duration = Duration::from_millis(100);
/// Far below every close timeout, far above scheduling noise.
const AT_ONCE: Duration = Duration::from_secs(1);
const WITHIN: Duration = Duration::from_secs(20);

struct Warm {
    actor: M2Actor,
    attempt: RotationAttemptIdentity,
    /// The old socket's command queue. There is no writer behind it.
    active: Option<mpsc::Receiver<CarrierCommand>>,
    control: mpsc::Receiver<crate::QueuedMessage>,
    events: mpsc::Receiver<ActorEvent>,
}

impl Warm {
    /// A negotiated session in `Preparing`, its candidate still dialling.
    fn dialling() -> Self {
        let (mut actor, attempt, active, control) = actor_with_a_dialling_candidate();
        actor.warms_candidates = true;
        actor.candidate_warm = Some(CandidateWarm::new(attempt.clone()));
        let (sender, events) = mpsc::channel(M2_EVENT_CAPACITY);
        actor.events = sender;
        Self {
            actor,
            attempt,
            active: Some(active),
            control,
            events,
        }
    }

    /// The same with the candidate installed and the owner's order given.
    async fn filling() -> (Self, Owner) {
        let mut warm = Self::dialling();
        let owner = warm.install().await;
        warm.allow().await.expect("ROTATE_WARM is accepted");
        (warm, owner)
    }

    async fn install(&mut self) -> Owner {
        let (client, server) = small_socket_pair().await;
        self.actor
            .handle_carrier_event(CarrierEvent::CandidateOpened {
                attempt: self.attempt.clone(),
                socket: Box::new(client),
                local_addr: None,
            })
            .await
            .expect("the socket opened");
        self.actor
            .handle_control(ControlMessage::DataReady(DataReady::new(
                "ready",
                "prepare",
                "session",
                1,
                self.attempt.new_generation,
                self.attempt.new_connection_id.clone(),
            )))
            .await
            .expect("the candidate is ready");
        assert!(self.actor.candidate.is_some(), "the candidate is installed");
        Owner {
            socket: server,
            reads: WarmReceiver::new(1, self.attempt.new_generation),
            generation: self.attempt.new_generation,
        }
    }

    fn message(&self) -> RotateWarm {
        RotateWarm {
            message_id: "warm".to_owned(),
            attempt: self.attempt.clone(),
            bytes_per_second: FAST,
        }
    }

    async fn allow(&mut self) -> Result<(), ClientError> {
        let message = ControlMessage::RotateWarm(self.message());
        self.actor.handle_control(message).await
    }

    fn order(&self) -> WarmOrder {
        self.actor.candidate_warm.as_ref().expect("warm").order()
    }

    fn counts(&self) -> crate::CandidateWarmCounts {
        self.actor.warm_totals.snapshot()
    }

    fn quiesce(&self) -> ControlMessage {
        ControlMessage::RotateQuiesce(RotateQuiesce {
            message_id: "quiesce".to_owned(),
            reply_to: "prepare".to_owned(),
            attempt: self.attempt.clone(),
            roster: tunnel_protocol::rotation_control::StreamRoster::new("snapshot", Vec::new()),
            remaining_ms: 5_000,
        })
    }

    fn abort(&self) -> ControlMessage {
        ControlMessage::RotateAbort(RotateAbort {
            message_id: "abort".to_owned(),
            reply_to: String::new(),
            attempt: self.attempt.clone(),
            reason: "candidate lost".to_owned(),
            remaining_ms: 5_000,
        })
    }

    fn recovery(&self) -> ControlMessage {
        ControlMessage::RecoveryBegin(RecoveryBegin {
            message_id: "recovery".to_owned(),
            reply_to: String::new(),
            attempt: RotationAttemptIdentity::new(
                "session",
                1,
                "owner",
                "recovery",
                self.attempt.old_generation,
                self.attempt.new_generation + 1,
                self.attempt.old_connection_id.clone(),
                "successor",
            ),
            episode_id: "episode".to_owned(),
            attempt_no: 1,
            roster: tunnel_protocol::rotation_control::StreamRoster::new("snapshot", Vec::new()),
            remaining_ms: self.actor.rotation.config().recovery_timeout_ms,
        })
    }

    /// The old socket is lost, as its reader reports it.
    async fn lose_the_old_socket(&mut self) {
        // No writer task answers a Close here, so let its queue be gone.
        self.active = None;
        let key = self.actor.active.key.clone();
        self.actor
            .handle_carrier_event(CarrierEvent::ReaderClosed {
                key,
                peer_closed: false,
                silent: false,
            })
            .await
            .expect("the loss is handled");
    }

    /// Wait until filler is stuck in the middle of a round.
    async fn stuck(&self, round_end: u64) {
        let mut last = self.counts().bytes_sent;
        loop {
            tokio::time::sleep(Duration::from_millis(150)).await;
            let now = self.counts().bytes_sent;
            assert!(now < round_end, "the whole round fitted in the buffers");
            if now == last {
                return;
            }
            last = now;
        }
    }

    /// The bytes sent, and when that number was first seen.
    fn progress_since(&self, last: (u64, Instant)) -> (u64, Instant) {
        let now = self.counts().bytes_sent;
        if now == last.0 {
            last
        } else {
            (now, Instant::now())
        }
    }

    /// The writer gives up on one message at the limit, and the actor reports
    /// the lost candidate once. The limit counts from the last one written.
    async fn lost_at_the_write_limit(&mut self, mut last: (u64, Instant)) {
        let event = timeout(WITHIN, async {
            loop {
                tokio::select! {
                    biased;
                    event = self.events.recv() => return event,
                    () = tokio::time::sleep(Duration::from_millis(20)) => {}
                }
                last = self.progress_since(last);
            }
        })
        .await
        .expect("the write limit passes")
        .expect("the queue is open");
        let waited = self.progress_since(last).1.elapsed();
        let limit = tunnel_protocol::WARM_WRITE_LIMIT;
        assert!(waited < limit + AT_ONCE, "reported after {waited:?}");
        assert!(matches!(
            &event,
            ActorEvent::Data(CarrierEvent::WriterFailed { key, .. })
                if key.generation == self.attempt.new_generation
        ));
        self.actor.reports_candidate_failure = true;
        self.actor
            .handle_event(event)
            .await
            .expect("a lost candidate does not end the session");
        assert!(self.actor.candidate.is_none());
        assert_eq!(self.order(), WarmOrder::Stop);
        let sent = drain_control_messages(&mut self.control);
        assert_eq!(candidate_failure_reports(&sent).len(), 1, "{sent:?}");
        self.allow().await.expect("too late, and ignored");
    }

    async fn stop(mut self) {
        self.active = None;
        self.actor.cancellation.cancel();
        self.actor.close_all_carriers().await;
    }
}

/// The owner's end of the candidate socket.
struct Owner {
    socket: WebSocketStream<TcpStream>,
    reads: WarmReceiver,
    generation: u64,
}

impl Owner {
    async fn next(&mut self) -> Message {
        timeout(WITHIN, self.socket.next())
            .await
            .expect("a message arrives")
            .expect("the socket is open")
            .expect("the socket works")
    }

    /// Read one filler message.
    async fn filler(&mut self) -> WarmRead {
        let Message::Binary(bytes) = self.next().await else {
            panic!("filler is binary");
        };
        self.reads.receive(&bytes).expect("valid filler")
    }

    async fn whole_round(&mut self) -> WarmProgress {
        let before = self.reads.progress().ack_due;
        loop {
            if let WarmRead::Progress(progress) = self.filler().await
                && progress.ack_due > before
            {
                return progress;
            }
        }
    }

    async fn ack(&mut self, total: u64) {
        let ack = WarmHeader {
            kind: WarmKind::Ack,
            epoch: 1,
            generation: self.generation,
            total,
        };
        self.socket
            .send(Message::Binary(ack.encode().to_vec().into()))
            .await
            .expect("the ACK is written");
    }

    /// Answer rounds until one of 384 KiB has begun, far more than the small
    /// buffers hold. Returns that round's end.
    async fn up_to_a_large_round(&mut self) -> u64 {
        loop {
            let round = self.whole_round().await;
            tokio::time::sleep(RTT).await;
            self.ack(round.ack_due).await;
            // 12 KiB * (1 + 2 + 4 + 8 + 16) are done, so 32 follows.
            if round.ack_due == 31 * 12 * 1024 {
                return 63 * 12 * 1024;
            }
        }
    }

    /// Everything until the socket ends: messages read, and whether a
    /// WebSocket Close was among them.
    async fn drain(&mut self) -> (usize, bool) {
        let mut messages = 0;
        timeout(WITHIN, async {
            loop {
                match self.socket.next().await {
                    Some(Ok(Message::Close(_))) => return (messages, true),
                    Some(Ok(_)) => messages += 1,
                    Some(Err(_)) | None => return (messages, false),
                }
            }
        })
        .await
        .expect("the socket ends")
    }
}

/// A loopback WebSocket whose kernel buffers are small, so that a peer that
/// stops reading blocks the writer soon.
async fn small_socket_pair() -> (ClientWebSocket, WebSocketStream<TcpStream>) {
    let server = tokio::net::TcpSocket::new_v4().expect("socket");
    server.set_recv_buffer_size(16 * 1024).expect("buffer");
    server
        .bind("127.0.0.1:0".parse().expect("address"))
        .expect("bind");
    let listener = server.listen(1).expect("listen");
    let address = listener.local_addr().expect("address");
    let client = tokio::net::TcpSocket::new_v4().expect("socket");
    client.set_send_buffer_size(16 * 1024).expect("buffer");
    let client = async {
        let stream = client.connect(address).await.expect("connect");
        tokio_tungstenite::client_async(
            format!("ws://{address}"),
            tokio_tungstenite::MaybeTlsStream::Plain(stream),
        )
        .await
        .expect("client handshake")
        .0
    };
    let server = async {
        let (stream, _) = listener.accept().await.expect("accept");
        accept_async(stream).await.expect("server handshake")
    };
    let (client, server) = tokio::join!(client, server);
    #[cfg(feature = "masque")]
    let client = ClientWebSocket::from(client);
    (client, server)
}

#[test]
fn hello_offers_warming() {
    let ControlMessage::Hello(hello) = m2_hello(&RuntimeConfig::default()) else {
        panic!("m2_hello builds a HELLO");
    };
    assert!(
        hello
            .features
            .iter()
            .any(|feature| feature == tunnel_protocol::ROTATE_WARM_CANDIDATE_FEATURE)
    );
}

#[tokio::test]
async fn warm_needs_negotiation_and_the_current_attempt() {
    let mut warm = Warm::dialling();
    warm.actor.warms_candidates = false;
    let error = warm.allow().await.expect_err("not negotiated");
    assert!(error.to_string().contains("not negotiated"), "{error}");
    assert_eq!(warm.order(), WarmOrder::Wait);

    warm.actor.warms_candidates = true;
    let mut other = warm.message();
    other.attempt.new_connection_id = "another".to_owned();
    let error = warm
        .actor
        .handle_control(ControlMessage::RotateWarm(other))
        .await
        .expect_err("another attempt");
    assert!(error.to_string().contains("attempt mismatch"), "{error}");
    assert_eq!(warm.order(), WarmOrder::Wait);

    // No rotation at all.
    warm.actor.candidate_warm = None;
    assert!(matches!(warm.allow().await, Err(ClientError::Protocol(_))));
}

/// The control socket can be faster than the candidate's: the order is kept,
/// and the ramp starts when the candidate is installed. A repeat is ignored.
#[tokio::test]
async fn an_order_before_the_candidate_is_installed_is_kept() {
    let mut warm = Warm::dialling();
    warm.allow().await.expect("kept");
    warm.allow().await.expect("a repeat is ignored");
    assert_eq!(warm.counts().ramps_started, 0);
    let mut owner = warm.install().await;
    warm.allow().await.expect("a repeat is ignored");
    let round = owner.whole_round().await;
    assert_eq!(round.ack_due, 12 * 1024);
    let counts = warm.counts();
    assert_eq!((counts.ramps_started, counts.ramps_finished), (1, 0));
    assert_eq!(warm.actor.data_budget.current(), 0, "filler is not charged");
    warm.stop().await;
}

/// Without an order the candidate stays silent, whatever was negotiated.
#[tokio::test]
async fn nothing_is_sent_without_an_order() {
    let mut warm = Warm::dialling();
    let mut owner = warm.install().await;
    assert!(
        timeout(Duration::from_millis(200), owner.socket.next())
            .await
            .is_err()
    );
    assert_eq!(warm.counts(), crate::CandidateWarmCounts::default());
    warm.stop().await;
}

/// QUIESCE stops filler for good. An ACK or filler that was on its way is
/// accepted, and a late `ROTATE_WARM` is ignored.
#[tokio::test]
async fn quiesce_stops_filler_and_a_late_ack_is_accepted() {
    let (mut warm, mut owner) = Warm::filling().await;
    let round = owner.whole_round().await;
    let quiesce = warm.quiesce();
    warm.actor
        .handle_control(quiesce)
        .await
        .expect("QUIESCE is accepted while filling");
    assert_eq!(warm.order(), WarmOrder::Stop);
    warm.allow().await.expect("late and ignored");
    assert_eq!(warm.order(), WarmOrder::Stop);
    owner.ack(round.ack_due).await;
    assert!(
        timeout(Duration::from_millis(300), owner.socket.next())
            .await
            .is_err(),
        "nothing is written after the stop"
    );
    assert!(
        warm.events.try_recv().is_err(),
        "the late ACK is not an error"
    );
    assert_eq!(warm.counts().bytes_sent, round.ack_due);

    // The owner may still have filler on the way. It is read and dropped for
    // as long as the socket lives, and no longer acknowledged.
    let mut fill = WarmHeader {
        kind: WarmKind::Fill,
        epoch: 1,
        generation: owner.generation,
        total: 4 * 1024,
    }
    .encode()
    .to_vec();
    fill.resize(4 * 1024, 0);
    owner
        .socket
        .send(Message::Binary(fill.into()))
        .await
        .expect("written");
    assert!(
        timeout(Duration::from_millis(300), owner.socket.next())
            .await
            .is_err()
    );
    assert!(
        warm.events.try_recv().is_err(),
        "it never reaches the actor"
    );
    assert_eq!(warm.counts().bytes_received, 4 * 1024);
    warm.stop().await;
}

/// Only the writer knows which ACK is right. A wrong one ends the session
/// like any malformed frame on the candidate.
#[tokio::test]
async fn a_wrong_ack_takes_the_malformed_frame_path() {
    let (mut warm, mut owner) = Warm::filling().await;
    let round = owner.whole_round().await;
    owner.ack(round.ack_due + 1).await;
    let event = timeout(WITHIN, warm.events.recv())
        .await
        .expect("the writer reports it")
        .expect("the queue is open");
    let error = warm
        .actor
        .handle_event(event)
        .await
        .expect_err("a protocol error");
    assert!(matches!(error, ClientError::Protocol(_)), "{error:?}");
    warm.stop().await;
}

/// Invalid filler, and any filler where it was not negotiated, reaches the
/// actor as a malformed frame. A real frame before COMMIT is still fatal.
#[tokio::test]
async fn invalid_filler_and_early_frames_are_refused() {
    let early = Frame::data(1, 2, 1, 1, 0, vec![1]).encode().expect("frame");
    let wrong_carrier = WarmHeader {
        kind: WarmKind::Done,
        epoch: 1,
        generation: 9,
        total: 0,
    }
    .encode()
    .to_vec();
    let mut valid = WarmHeader {
        kind: WarmKind::Fill,
        epoch: 1,
        generation: 2,
        total: 4 * 1024,
    }
    .encode()
    .to_vec();
    valid.resize(4 * 1024, 0);
    for (message, negotiated) in [(early, true), (wrong_carrier, true), (valid, false)] {
        let mut warm = Warm::dialling();
        if !negotiated {
            warm.actor.warms_candidates = false;
            warm.actor.candidate_warm = None;
        }
        let mut owner = warm.install().await;
        owner
            .socket
            .send(Message::Binary(message.into()))
            .await
            .expect("written");
        let event = timeout(WITHIN, warm.events.recv())
            .await
            .expect("the reader passes it on")
            .expect("the queue is open");
        let error = warm
            .actor
            .handle_event(event)
            .await
            .expect_err("a protocol error");
        assert!(matches!(error, ClientError::Protocol(_)), "{error:?}");
        warm.stop().await;
    }
}

/// A command waits for one filler message at most, not for the round.
#[tokio::test]
async fn a_barrier_overtakes_a_round() {
    let (mut warm, mut owner) = Warm::filling().await;
    let round_end = owner.up_to_a_large_round().await;
    let _ = owner.filler().await;
    warm.actor
        .candidate
        .as_ref()
        .expect("candidate")
        .tx
        .try_send(CarrierCommand::Barrier)
        .expect("the queue has room");
    loop {
        tokio::select! {
            biased;
            event = warm.events.recv() => {
                assert!(matches!(
                    event,
                    Some(ActorEvent::Data(CarrierEvent::BarrierComplete { .. }))
                ));
                break;
            }
            // Read slowly, so that the round is still going on.
            () = tokio::time::sleep(Duration::from_millis(5)) => {
                let _ = owner.filler().await;
            }
        }
    }
    assert!(warm.counts().bytes_sent < round_end, "the round went first");
    warm.stop().await;
}

/// An owner that stops reading in the middle of a round must not hold up the
/// actor: closing drops the socket, without a flush and without a Close.
#[tokio::test]
async fn an_abort_drops_a_half_written_filler_at_once() {
    let (mut warm, mut owner) = Warm::filling().await;
    let round_end = owner.up_to_a_large_round().await;
    warm.stuck(round_end).await;
    let abort = warm.abort();
    let started = Instant::now();
    warm.actor
        .handle_control(abort)
        .await
        .expect("the abort is handled");
    let elapsed = started.elapsed();
    assert!(elapsed < AT_ONCE, "the actor waited {elapsed:?}");
    assert_eq!(warm.order(), WarmOrder::Stop);
    assert!(
        drain_control_messages(&mut warm.control)
            .iter()
            .any(|message| matches!(message, ControlMessage::RotateAborted(_)))
    );
    let (_, closed) = owner.drain().await;
    assert!(!closed, "a half-written message is not followed by a Close");
    warm.stop().await;
}

/// The same for shutdown, which cancels the session's own token.
#[tokio::test]
async fn shutdown_drops_a_half_written_filler_at_once() {
    let (warm, mut owner) = Warm::filling().await;
    let round_end = owner.up_to_a_large_round().await;
    warm.stuck(round_end).await;
    let started = Instant::now();
    warm.stop().await;
    let elapsed = started.elapsed();
    assert!(elapsed < AT_ONCE, "shutdown waited {elapsed:?}");
    let (_, closed) = owner.drain().await;
    assert!(!closed);
}

/// Between messages the stream is whole, so the close stays graceful even
/// though the round was never acknowledged.
#[tokio::test]
async fn an_unacknowledged_whole_round_still_closes_gracefully() {
    let (mut warm, mut owner) = Warm::filling().await;
    owner.whole_round().await;
    let abort = warm.abort();
    let started = Instant::now();
    warm.actor.handle_control(abort).await.expect("aborted");
    assert!(started.elapsed() < AT_ONCE);
    let (messages, closed) = owner.drain().await;
    assert_eq!((messages, closed), (0, true));
    warm.stop().await;
}

/// With nobody closing the carrier, the write limit ends a stuck write and
/// the loss is reported like any other writer failure.
#[tokio::test]
async fn a_stuck_filler_write_loses_the_candidate_at_its_limit() {
    let (mut warm, mut owner) = Warm::filling().await;
    let round_end = owner.up_to_a_large_round().await;
    let last = (warm.counts().bytes_sent, Instant::now());
    warm.lost_at_the_write_limit(last).await;
    assert!(warm.counts().bytes_sent < round_end);
    warm.stop().await;
}

/// The same when QUIESCE arrives while the write is stuck. The owner may not
/// see the close for a long time, so the report must still go out.
///
/// QUIESCE stops filler after the current message, so that message must be
/// the one that never ends. A full socket cannot promise that: Windows takes
/// more data even after a pause of a second.
#[tokio::test]
async fn a_stuck_filler_write_is_reported_after_quiesce_too() {
    let (mut warm, mut owner) = Warm::filling().await;
    let round = owner.whole_round().await;
    let totals = Arc::clone(&warm.actor.warm_totals);
    totals.hold.wanted.store(true, Ordering::Relaxed);
    owner.ack(round.ack_due).await;
    timeout(WITHIN, totals.hold.started.notified())
        .await
        .expect("the next round begins");
    let last = (warm.counts().bytes_sent, Instant::now());
    let quiesce = warm.quiesce();
    warm.actor.handle_control(quiesce).await.expect("QUIESCE");
    assert_eq!(warm.actor.rotation.phase(), RotationPhase::Quiescing);
    assert_eq!(warm.order(), WarmOrder::Stop);
    warm.lost_at_the_write_limit(last).await;
    assert_eq!(warm.counts().bytes_sent, last.0);
    warm.stop().await;
}

/// The old socket is lost while the candidate warms up. The owner is told,
/// filler stops, and RECOVERY_BEGIN closes both sockets and names both.
#[tokio::test]
async fn losing_the_old_socket_while_preparing_is_reported_and_recovers() {
    let (mut warm, mut owner) = Warm::filling().await;
    owner.whole_round().await;
    assert_eq!(warm.actor.rotation.phase(), RotationPhase::Preparing);
    warm.lose_the_old_socket().await;
    assert_eq!(warm.order(), WarmOrder::Stop);
    let reports = drain_control_messages(&mut warm.control)
        .into_iter()
        .filter_map(|message| match message {
            ControlMessage::RotateRequest(request) => Some(request),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(reports.len(), 1, "one data-loss report: {reports:?}");
    assert_eq!(reports[0].reason.as_deref(), Some("data_loss"));
    assert_eq!(reports[0].generation, warm.attempt.old_generation);
    assert_eq!(reports[0].connection_id, warm.attempt.old_connection_id);

    let recovery = warm.recovery();
    let started = Instant::now();
    warm.actor
        .handle_control(recovery)
        .await
        .expect("recovery supersedes the attempt");
    assert!(started.elapsed() < AT_ONCE);
    assert!(warm.actor.candidate.is_none());
    let closed = drain_control_messages(&mut warm.control)
        .into_iter()
        .find_map(|message| match message {
            ControlMessage::RecoveryClosed(closed) => Some(closed.closed_connection_ids),
            _ => None,
        })
        .expect("RECOVERY_CLOSED is sent");
    assert_eq!(closed, ["active", "candidate"]);
    warm.stop().await;
}

/// The owner can notice the loss first and begin recovery in mid-round,
/// while this side still holds both sockets.
#[tokio::test]
async fn recovery_in_the_middle_of_a_round_does_not_wait_for_the_owner() {
    let (mut warm, mut owner) = Warm::filling().await;
    let round_end = owner.up_to_a_large_round().await;
    warm.stuck(round_end).await;
    warm.active = None;
    // The fixture's old socket has no tasks. Only a carrier with a task to
    // join gives evidence that it closed.
    warm.actor.active.reader = Some(tokio::spawn(async {}));
    let recovery = warm.recovery();
    let started = Instant::now();
    warm.actor
        .handle_control(recovery)
        .await
        .expect("recovery supersedes the attempt");
    let elapsed = started.elapsed();
    assert!(elapsed < AT_ONCE, "the actor waited {elapsed:?}");
    assert_eq!(warm.order(), WarmOrder::Stop);
    let (_, closed) = owner.drain().await;
    assert!(!closed);
    warm.stop().await;
}
