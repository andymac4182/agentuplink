//! Filler on a real rotation candidate socket, against the real relay. The
//! test is the device.

use super::*;
use crate::actor::WarmCandidateCounters;
use tunnel_protocol::{
    Frame, ROTATE_WARM_CANDIDATE_FEATURE,
    rotation_control::RotateWarm,
    warm::{WarmProgress, WarmRead, WarmReceiver, WarmSender, is_warm_message},
};

const RATE: usize = 32 * 1024 * 1024;

struct Rig {
    relay: Relay,
    control: Socket,
    old: Socket,
    candidate: Socket,
    epoch: u64,
    generation: u64,
    /// Control messages after the candidate's DATA_READY.
    warm: Option<RotateWarm>,
}

async fn send_control(socket: &mut Socket, message: ControlMessage) {
    let text = crate::wire::encode_control_message(&message).expect("encode");
    socket
        .send(ClientMessage::Text(text.into()))
        .await
        .expect("send");
}

async fn next_control(socket: &mut Socket) -> ControlMessage {
    loop {
        match next(socket).await {
            ClientMessage::Text(text) => {
                match crate::wire::parse_control(text.as_bytes()).expect("control message") {
                    ControlMessage::OwnerFence(_) | ControlMessage::Ping(_) => {}
                    message => return message,
                }
            }
            ClientMessage::Ping(_) | ClientMessage::Pong(_) => {}
            other => panic!("expected a control message, got {other:?}"),
        }
    }
}

/// A session with an attached rotation candidate. `bytes` of data each way
/// are counted while the rotation is prepared.
async fn rig(negotiated: bool, bytes: usize) -> Rig {
    let relay = start(true, false).await;
    let device = &relay.device;
    let mut control = open(
        &relay,
        "/v1/tunnel/control",
        CONTROL_KEY_PROOF_SUBPROTOCOL,
        None,
    )
    .await
    .expect("upgrade");
    let issued = challenge(&mut control).await;
    let proof = device.prove(&answer(&issued, DeviceProofRole::Control, None));
    let proof_id = proof.message_id.clone();
    send_proof(&mut control, proof).await;
    accepted(&mut control, &proof_id).await;
    let mut hello = Hello::new("hello-warm", device.connector_id(), MAJOR, 0);
    hello.features = vec![
        "echo".to_owned(),
        crate::wire::ORDERED_ROTATION_FEATURE.to_owned(),
    ];
    if negotiated {
        hello
            .features
            .push(ROTATE_WARM_CANDIDATE_FEATURE.to_owned());
    }
    send_control(&mut control, ControlMessage::Hello(hello)).await;
    let welcome = welcome(&mut control).await;
    assert_eq!(
        welcome
            .supported_features
            .iter()
            .any(|feature| feature == ROTATE_WARM_CANDIDATE_FEATURE),
        negotiated,
        "WELCOME lists the feature only for a connector that named it"
    );
    let old = attach_data(&relay, &mut control, &welcome.attachment_ticket).await;
    let prepare = request_rotation(&mut control, &welcome).await;
    relay
        .handle
        .count_data_bytes_for_test(tenant_id(), device.device_id, bytes)
        .await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let candidate = attach_data(&relay, &mut control, &prepare.attachment_ticket).await;
    let warm = match next_control(&mut control).await {
        ControlMessage::RotateWarm(warm) => Some(warm),
        ControlMessage::RotateQuiesce(_) => None,
        other => panic!("expected ROTATE_WARM or ROTATE_QUIESCE, got {other:?}"),
    };
    Rig {
        epoch: welcome.epoch,
        generation: prepare.attempt.new_generation,
        relay,
        control,
        old,
        candidate,
        warm,
    }
}

impl Rig {
    async fn counters(&self) -> WarmCandidateCounters {
        self.relay
            .handle
            .snapshot()
            .await
            .expect("snapshot")
            .warm_candidates
    }

    async fn sessions(&self) -> usize {
        self.relay
            .handle
            .snapshot()
            .await
            .expect("snapshot")
            .sessions
            .len()
    }

    /// The first filler message a connector would send.
    fn first_fill(&self) -> (WarmSender, Vec<u8>) {
        let mut sender = WarmSender::new(self.epoch, self.generation);
        sender.start(RATE as u64);
        let fill = sender.next_message(0).expect("a first message");
        (sender, fill)
    }

    async fn send_candidate(&mut self, bytes: Vec<u8>) {
        self.candidate
            .send(ClientMessage::Binary(bytes.into()))
            .await
            .expect("send on the candidate");
    }
}

/// Whether anything but Ping and Pong arrives within `within`.
async fn silent(socket: &mut Socket, within: Duration) -> bool {
    let until = tokio::time::Instant::now() + within;
    loop {
        match tokio::time::timeout_at(until, socket.next()).await {
            Err(_) => return true,
            Ok(Some(Ok(ClientMessage::Ping(_) | ClientMessage::Pong(_)))) => {}
            Ok(_) => return false,
        }
    }
}

/// The relay waits for the connector's first filler, both ramps finish, and
/// only then does QUIESCE go out.
#[tokio::test]
async fn both_ramps_run_on_the_candidate_before_quiesce() {
    let mut rig = rig(true, RATE).await;
    let warm = rig.warm.clone().expect("a busy session is warmed");
    assert_eq!(warm.attempt.new_generation, rig.generation);
    assert!(warm.bytes_per_second >= 1024 * 1024);
    assert!(
        silent(&mut rig.candidate, Duration::from_millis(100)).await,
        "the relay sends nothing before the connector's first filler"
    );

    let clock = std::time::Instant::now();
    let now = || u64::try_from(clock.elapsed().as_millis()).expect("milliseconds");
    let mut reads = WarmReceiver::new(rig.epoch, rig.generation);
    let mut writes = WarmSender::new(rig.epoch, rig.generation);
    writes.start(warm.bytes_per_second);
    // QUIESCE ends the relay's filler, so its own DONE may never be sent.
    let quiesce = loop {
        while let Some(message) = writes.next_message(now()) {
            rig.send_candidate(message).await;
        }
        tokio::select! {
            message = next_control(&mut rig.control) => break message,
            message = next(&mut rig.candidate) => {
                let ClientMessage::Binary(bytes) = message else { continue };
                match reads.receive(&bytes).expect("valid filler") {
                    WarmRead::Progress(progress) => {
                        writes.observe(progress, now()).expect("valid ACK");
                    }
                    WarmRead::Dropped => {}
                    WarmRead::NotWarm => panic!("a frame on a candidate that is not committed"),
                }
            }
        }
    };
    match quiesce {
        ControlMessage::RotateQuiesce(quiesce) => assert_eq!(quiesce.attempt, warm.attempt),
        other => panic!("expected ROTATE_QUIESCE, got {other:?}"),
    }
    assert!(writes.stats().finish.is_some());
    // The relay's last message, its DONE, may still be on its way.
    while let Ok(Some(Ok(message))) =
        timeout(Duration::from_millis(100), rig.candidate.next()).await
    {
        if let ClientMessage::Binary(bytes) = message {
            reads.receive(&bytes).expect("valid filler");
        }
    }
    let counters = rig.counters().await;
    assert_eq!((counters.started, counters.both_done), (1, 1));
    assert_eq!(counters.filler_bytes_sent, reads.received_bytes());
    assert_eq!(counters.filler_bytes_received, writes.stats().sent_bytes);

    assert!(counters.filler_bytes_sent > 0);
    assert_eq!(rig.sessions().await, 1);
    assert!(silent(&mut rig.old, Duration::from_millis(50)).await);
}

/// The connector never sends filler. The deadline passes and the rotation
/// goes on; the filler that then arrives is dropped without an answer.
#[tokio::test]
async fn a_silent_connector_only_delays_quiesce_and_late_filler_is_dropped() {
    let mut rig = rig(true, RATE).await;
    assert!(rig.warm.is_some());
    let waited = std::time::Instant::now();
    assert!(matches!(
        next_control(&mut rig.control).await,
        ControlMessage::RotateQuiesce(_)
    ));
    assert!(waited.elapsed() < Duration::from_secs(5));
    let (_, fill) = rig.first_fill();
    rig.send_candidate(fill).await;
    assert!(silent(&mut rig.candidate, Duration::from_millis(200)).await);
    assert_eq!(rig.sessions().await, 1);
    let counters = rig.counters().await;
    assert_eq!((counters.started, counters.bound_expired), (1, 1));
    assert_eq!(counters.filler_bytes_sent, 0);
    assert!(counters.filler_bytes_received > 0);
}

/// The connector was not asked for filler, so sending it is a violation even
/// though the feature was negotiated.
#[tokio::test]
async fn filler_on_a_candidate_that_is_not_warmed_ends_the_session() {
    let rig = rig(true, 0).await;
    assert!(rig.warm.is_none());
    assert_eq!(rig.counters().await.skipped_quiet, 1);
    let (_, fill) = rig.first_fill();
    ends_the_session(rig, fill).await;
}

async fn ends_the_session(mut rig: Rig, bytes: Vec<u8>) {
    rig.send_candidate(bytes).await;
    timeout(BUDGET, async {
        while rig.sessions().await != 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the session ends");
}

#[tokio::test]
async fn filler_ends_a_session_that_did_not_negotiate_it() {
    let rig = rig(false, RATE).await;
    assert!(rig.warm.is_none());
    let (_, fill) = rig.first_fill();
    ends_the_session(rig, fill).await;
}

#[tokio::test]
async fn invalid_filler_ends_the_session() {
    // For another generation.
    let stale = rig(true, RATE).await;
    let mut sender = WarmSender::new(stale.epoch, stale.generation + 1);
    sender.start(RATE as u64);
    let fill = sender.next_message(0).expect("a message");
    ends_the_session(stale, fill).await;

    // An ACK for filler that was never sent.
    let early = rig(true, RATE).await;
    let mut sender = WarmSender::new(early.epoch, early.generation);
    sender
        .observe(
            WarmProgress {
                ack_due: 7,
                ..WarmProgress::default()
            },
            0,
        )
        .expect("an ACK to write");
    let ack = sender.next_message(0).expect("the ACK");
    assert!(is_warm_message(&ack));
    ends_the_session(early, ack).await;
}

/// Filler never makes the old socket special: it is refused there.
#[tokio::test]
async fn filler_on_the_old_socket_ends_the_session() {
    let mut rig = rig(true, RATE).await;
    let (_, fill) = rig.first_fill();
    assert!(Frame::decode(&fill).is_err());
    rig.old
        .send(ClientMessage::Binary(fill.into()))
        .await
        .expect("send");
    timeout(BUDGET, async {
        while rig.sessions().await != 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the session ends");
}
