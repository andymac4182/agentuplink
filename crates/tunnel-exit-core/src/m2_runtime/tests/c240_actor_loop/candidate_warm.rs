//! Filler on a rotation candidate through the real session loop and a real
//! mTLS dial. The owner is the test and uses the protocol crate's own sender
//! and receiver. Each failure path is covered in `tests/candidate_warm.rs`.
use super::e1_34_candidate_redial::{prepare, stop};
use super::*;
use tunnel_protocol::rotation_control::{DrainProof, DrainProofRef, StreamRoster};
use tunnel_protocol::{WarmHeader, WarmKind, WarmRead, WarmReceiver, WarmSender};

const WITHIN: Duration = Duration::from_secs(30);
/// About 540 Mbit/s, so that a simulated 50 ms round trip needs a real ramp.
const RATE: u64 = 67_000_000;
const RTT: Duration = Duration::from_millis(50);

async fn run(scenario: impl AsyncFnOnce(&mut Fixture) -> Proof) -> Proof {
    let script = Script {
        warms_candidates: true,
        ..Script::default()
    };
    let mut fixture = Fixture::scripted(Some(script)).await?;
    let outcome = match timeout(WITHIN, scenario(&mut fixture)).await {
        Ok(outcome) => outcome,
        Err(_) => Err("scenario exceeded its bound".to_owned()),
    };
    combine(outcome, stop(&mut fixture).await)
}

async fn control_reply<T>(
    fixture: &Fixture,
    select: impl Fn(&ControlMessage) -> Option<T>,
) -> Proof<T> {
    fixture
        .control
        .wait(|log| {
            log.iter().find_map(|wire| match wire {
                Wire::Control(message) => select(message),
                _ => None,
            })
        })
        .await
}

/// Both sides ramp up on the candidate and the handover commits on it.
/// After QUIESCE the owner's peer decodes everything as real frames, so any
/// later filler from the exit would fail the test.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn both_sides_warm_the_candidate_and_the_handover_commits_on_it() {
    run(async |fixture| {
        fixture.control.control(prepare(10_000)).await?;
        let mut socket = fixture
            .candidate
            .as_mut()
            .ok_or("candidate missing")?
            .take_socket()
            .await?;
        fixture
            .control
            .control(ControlMessage::DataReady(DataReady::new(
                "c240-ready",
                "c240-prepare",
                "session",
                1,
                2,
                "c240-candidate",
            )))
            .await?;
        fixture
            .control
            .control(ControlMessage::RotateWarm(RotateWarm {
                message_id: "c240-warm".to_owned(),
                attempt: Fixture::attempt(),
                bytes_per_second: RATE,
            }))
            .await?;

        let clock = Instant::now();
        let now = || u64::try_from(clock.elapsed().as_millis()).unwrap_or(u64::MAX);
        let mut reads = WarmReceiver::new(1, 2);
        let mut warm = WarmSender::starting_on_peer_fill(1, 2, RATE);
        loop {
            while let Some(message) = warm.next_message(now()) {
                let header = WarmHeader::decode(&message).map_err(|e| e.to_string())?;
                if header.kind == WarmKind::Ack {
                    tokio::time::sleep(RTT).await;
                }
                socket
                    .send(Message::Binary(message.into()))
                    .await
                    .map_err(|e| e.to_string())?;
            }
            if warm.take_both_done() {
                break;
            }
            let Some(Ok(Message::Binary(bytes))) = socket.next().await else {
                return Err("the candidate ended while warming".to_owned());
            };
            match reads.receive(&bytes).map_err(|e| e.to_string())? {
                WarmRead::NotWarm => return Err("a frame before COMMIT".to_owned()),
                WarmRead::Dropped => {}
                WarmRead::Progress(progress) => {
                    warm.observe(progress, now()).map_err(|e| e.to_string())?;
                }
            }
        }
        let from_exit = reads.received_bytes();
        let from_owner = warm.stats().sent_bytes;
        require!(
            from_exit > 200 * 1024,
            "the exit sent only {from_exit} bytes, which is no ramp"
        );

        // The ordinary handover, on the warmed socket.
        fixture.candidate.as_mut().ok_or("candidate missing")?.peer = Some(Peer::spawn(socket));
        let attempt = Fixture::attempt();
        fixture
            .control
            .control(ControlMessage::RotateQuiesce(RotateQuiesce {
                message_id: "c240-quiesce".to_owned(),
                reply_to: "c240-prepare".to_owned(),
                attempt: attempt.clone(),
                roster: StreamRoster::new("c240-roster", Vec::new()),
                remaining_ms: 10_000,
            }))
            .await?;
        let frozen = control_reply(fixture, |message| match message {
            ControlMessage::RotateFrozen(frozen) => Some(frozen.clone()),
            _ => None,
        })
        .await?;
        let owner_fence = FenceSnapshot::new("c240-roster", Vec::new());
        fixture
            .control
            .control(ControlMessage::RotateFrozen(RotateFrozen {
                message_id: "c240-owner-frozen".to_owned(),
                reply_to: frozen.message_id.clone(),
                attempt: attempt.clone(),
                snapshot: owner_fence.clone(),
            }))
            .await?;
        let drained = control_reply(fixture, |message| match message {
            ControlMessage::RotateDrained(drained) => Some(drained.clone()),
            _ => None,
        })
        .await?;
        let exit_digest = frozen.snapshot.digest().map_err(|e| e.to_string())?;
        fixture
            .control
            .control(ControlMessage::RotateDrained(RotateDrained {
                message_id: "c240-owner-drained".to_owned(),
                reply_to: frozen.message_id,
                attempt: attempt.clone(),
                proof: DrainProof::new(
                    "c240-roster",
                    exit_digest.clone(),
                    Direction::ConnectorToRelay,
                    Vec::new(),
                ),
            }))
            .await?;
        let reference = |fence_digest: String, direction| DrainProofRef {
            snapshot_id: "c240-roster".to_owned(),
            fence_digest,
            direction,
        };
        fixture
            .control
            .control(ControlMessage::RotateCommit(RotateCommit {
                message_id: "c240-commit".to_owned(),
                reply_to: drained.message_id,
                attempt,
                snapshot_id: "c240-roster".to_owned(),
                drain_proofs: vec![
                    reference(exit_digest, Direction::ConnectorToRelay),
                    reference(
                        owner_fence.digest().map_err(|e| e.to_string())?,
                        Direction::RelayToConnector,
                    ),
                ],
            }))
            .await?;
        control_reply(fixture, |message| {
            matches!(message, ControlMessage::RotateCommitted(_)).then_some(())
        })
        .await?;

        // The warmed socket is the active one now, and still works.
        let peer = fixture
            .candidate
            .as_ref()
            .and_then(|candidate| candidate.peer.as_ref())
            .ok_or("candidate peer missing")?;
        peer.barrier(b"warm-after-commit").await?;
        fixture.control.barrier(b"warm-control").await?;
        let status = fixture.status.borrow().clone();
        // The status names the old generation until that socket is retired.
        require!(
            status.phase == "retiring",
            "the commit left the phase {}",
            status.phase
        );
        let counts = status.candidate_warm;
        require!(
            counts.largest_round > 100 * 1024 && counts.ramps_slow <= 1,
            "the ramp stopped at {} bytes",
            counts.largest_round
        );
        require!(
            counts
                == crate::CandidateWarmCounts {
                    ramps_started: 1,
                    ramps_finished: 1,
                    ramps_slow: counts.ramps_slow,
                    largest_round: counts.largest_round,
                    bytes_sent: from_exit,
                    bytes_received: from_owner,
                },
            "the status counts {counts:?}, not {from_exit} sent and {from_owner} received"
        );
        Ok(())
    })
    .await
    .expect("a warmed candidate is committed");
}
