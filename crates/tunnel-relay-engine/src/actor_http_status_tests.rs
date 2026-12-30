//! M6-C427. The last data frame can acknowledge every request byte
//! while the exit's dispatch proof is still queued on control.

use super::*;
use crate::actor::{self, http_stream::HttpStreamWatchers};
use tokio::time::{Instant as Clock, advance};
use tunnel_http_bridge::{CarrierEvent, CarrierReader, Execution, HttpErrorCode};
use tunnel_protocol::reset_reason::AUTHORIZATION_STALE as STALE;

fn sent_request(label: &str) -> (FreezeFixture, HttpStreamWatchers) {
    let mut fixture = FreezeFixture::new(label, false);
    let watchers = attach_http(&mut fixture);
    assert!(
        fixture
            .actor
            .finish_http_stream(&fixture.key, STREAM_ID, OPERATION_ID)
    );
    drain_data(&mut fixture.old_rx);
    (fixture, watchers)
}

fn stale_reset(fixture: &FreezeFixture) -> Frame {
    Frame::reset(
        fixture.key.epoch,
        fixture.attempt.old_generation,
        STREAM_ID,
        1,
        1,
        STALE,
    )
}

fn proof_detail() -> tunnel_protocol::ResultDetail {
    tunnel_protocol::ResultDetail {
        code: "HTTP_STREAM_INTERRUPTED".to_owned(),
        execution: "not_dispatched".to_owned(),
    }
}

fn proof(key: &SessionKey) -> tunnel_protocol::ResultStatus {
    tunnel_protocol::ResultStatus::new(
        "proof",
        key.session_id.clone(),
        key.epoch,
        STREAM_ID,
        OPERATION_ID,
        "failed",
        Some(proof_detail()),
    )
}

async fn deliver(fixture: &mut FreezeFixture, status: tunnel_protocol::ResultStatus) {
    fixture
        .actor
        .inbound_control(fixture.key.clone(), ControlMessage::ResultStatus(status))
        .await;
}

fn forgets(fixture: &mut FreezeFixture) -> Vec<StreamForget> {
    FreezeFixture::stream_forgets(&fixture.drain_control())
}

async fn elapse(fixture: &mut FreezeFixture, millis: u64) {
    advance(StdDuration::from_millis(millis)).await;
    fixture.actor.service_http_status_wakes(Clock::now());
}

#[tokio::test(start_paused = true)]
async fn m6_c427_data_first_does_not_close_the_waiting_status_receiver() {
    let (mut fixture, watchers) = sent_request("status-behind-data");
    let key = fixture.key.clone();
    fixture.connector_frame(stale_reset(&fixture)).await;
    assert_eq!(
        watchers.peer_reset.borrow().as_ref().map(|v| v.reason),
        Some(STALE)
    );
    assert!(matches!(watchers.result_status.has_changed(), Ok(false)));
    assert!(forgets(&mut fixture).is_empty());

    for wrong in [
        tunnel_protocol::ResultStatus {
            session_id: "another-session".into(),
            ..proof(&key)
        },
        tunnel_protocol::ResultStatus {
            epoch: key.epoch + 1,
            ..proof(&key)
        },
        tunnel_protocol::ResultStatus {
            stream_id: STREAM_ID + 1,
            ..proof(&key)
        },
        tunnel_protocol::ResultStatus {
            operation_id: "another-operation".into(),
            ..proof(&key)
        },
    ] {
        deliver(&mut fixture, wrong).await;
        assert!(matches!(watchers.result_status.has_changed(), Ok(false)));
    }
    elapse(&mut fixture, 499).await;
    assert!(fixture.actor.flush_owner_stream_forgets(&key));
    assert!(forgets(&mut fixture).is_empty());
    deliver(&mut fixture, proof(&key)).await;
    assert_eq!(*watchers.result_status.borrow(), Some(proof_detail()));
    let released = forgets(&mut fixture);
    assert_eq!(released.len(), 1, "the proof itself unblocks reclamation");
    assert!(fixture.actor.http_maintenance.status_wakes.is_empty());
    assert_eq!(released[0].stream_id, STREAM_ID);
    assert_eq!(released[0].operation_id, OPERATION_ID);
    deliver(&mut fixture, proof(&key)).await;
    assert!(forgets(&mut fixture).is_empty());
    assert!(!fixture.session().streams.contains_key(&STREAM_ID));
}

#[tokio::test(start_paused = true)]
async fn m6_c427_missing_status_only_waits_for_the_original_grace_period() {
    let (mut fixture, watchers) = sent_request("no-status");
    let key = fixture.key.clone();
    let reset = stale_reset(&fixture);
    let until = Clock::now() + StdDuration::from_millis(500);
    fixture.connector_frame(reset.clone()).await;
    assert_eq!(
        fixture.actor.http_maintenance.status_wakes.armed_for(&key),
        Some(until)
    );
    elapse(&mut fixture, 499).await;
    fixture.connector_frame(reset).await;
    assert_eq!(
        fixture.actor.http_maintenance.status_wakes.armed_for(&key),
        Some(until)
    );
    assert!(forgets(&mut fixture).is_empty());
    elapse(&mut fixture, 1).await;
    assert!(fixture.actor.http_maintenance.status_wakes.is_empty());
    assert_eq!(forgets(&mut fixture).len(), 1);
    assert!(watchers.result_status.borrow().is_none());
    assert!(watchers.result_status.has_changed().is_err());
    assert!(!fixture.session().streams.contains_key(&STREAM_ID));
}

#[tokio::test(start_paused = true)]
async fn m6_c427_live_reader_and_reset_signal_agree_after_reclamation() {
    for with_proof in [false, true] {
        let (mut fixture, watchers) = sent_request("live-status-reader");
        let key = fixture.key.clone();
        let stream = &fixture.session().streams[&STREAM_ID];
        let registration = actor::HttpStreamRegistration {
            base: actor::ConsumerStreamRegistration {
                key: key.clone(),
                stream_id: STREAM_ID,
                operation_id: OPERATION_ID.to_owned(),
                closed: stream.closed.clone(),
                admission_lease: stream.admission_lease.clone(),
                open_refusal: stream.open_refusal.clone(),
                place: None,
            },
            request_handoff_capacity: tunnel_http_bridge::HANDOFF_CAPACITY,
            peer_reset: watchers.peer_reset,
            terminal: watchers.terminal,
            result_status: watchers.result_status,
            freeze: watchers.freeze,
            body_zstd: false,
        };
        // The fixture owns the real sequence and FORGET state. The handle
        // drops reads after release so the reader must consult its watches.
        let (handle, _) = actor::RelayHandle::refusing_http_writes_for_test("STREAM_NOT_FOUND");
        let (_writer, mut reader, signal_task, _freeze) =
            crate::http::forward::actor_carriers(&std::sync::Arc::new(handle), registration);
        let mut signal = reader.reset_signal();
        fixture.connector_frame(stale_reset(&fixture)).await;
        tokio::task::yield_now().await;
        elapse(&mut fixture, 499).await;
        assert!(!signal_task.is_finished());
        let expected = if with_proof {
            deliver(&mut fixture, proof(&key)).await;
            Execution::NotDispatched
        } else {
            elapse(&mut fixture, 1).await;
            Execution::Unknown
        };
        assert_eq!(forgets(&mut fixture).len(), 1);
        signal_task.await.expect("signal completed");
        let result = signal.wait().await;
        assert!(!result.after_fin);
        assert_eq!(result.detail.code, HttpErrorCode::StreamInterrupted);
        assert_eq!(result.detail.execution, expected);
        assert_eq!(reader.next().await, CarrierEvent::Reset(result.detail));
    }
}

#[tokio::test(start_paused = true)]
async fn m6_c427_timeout_never_bypasses_a_full_control_writer() {
    let (mut fixture, watchers) = sent_request("full-control");
    let key = fixture.key.clone();
    fixture.connector_frame(stale_reset(&fixture)).await;
    let control = fixture.session().control_tx.clone();
    let permits = control
        .try_reserve_many(control.capacity())
        .expect("reserve all free slots");
    elapse(&mut fixture, 500).await;
    assert!(fixture.actor.http_maintenance.status_wakes.is_empty());
    assert!(fixture.session().streams.contains_key(&STREAM_ID));
    assert!(forgets(&mut fixture).is_empty());
    deliver(&mut fixture, proof(&key)).await;
    assert!(watchers.result_status.borrow().is_none());
    drop(permits);
    assert!(fixture.actor.flush_owner_stream_forgets(&key));
    assert_eq!(forgets(&mut fixture).len(), 1);
    assert!(fixture.actor.flush_owner_stream_forgets(&key));
    assert!(forgets(&mut fixture).is_empty());
}

#[tokio::test(start_paused = true)]
async fn m6_c427_session_close_removes_its_wake() {
    let (mut fixture, watchers) = sent_request("close-grace");
    let key = fixture.key.clone();
    fixture.connector_frame(stale_reset(&fixture)).await;
    assert_eq!(fixture.actor.http_maintenance.status_wakes.len(), 1);
    fixture.actor.close_session(&key, "TEST_SESSION_END").await;
    assert!(fixture.actor.http_maintenance.status_wakes.is_empty());
    assert!(watchers.result_status.borrow().is_none());
    assert!(watchers.result_status.has_changed().is_err());
}

#[tokio::test(start_paused = true)]
async fn m6_c427_stale_reset_and_status_cannot_change_a_frozen_roster() {
    for late in [true, false] {
        let (mut fixture, watchers) = sent_request("status-during-freeze");
        let key = fixture.key.clone();
        fixture.connector_frame(stale_reset(&fixture)).await;
        fixture.quiesce();
        if late {
            // A frozen roster retains the stream even after the deadline.
            // Try delivering before the wake branch runs at the same time.
            advance(StdDuration::from_millis(500)).await;
        }
        deliver(&mut fixture, proof(&key)).await;
        fixture.actor.service_http_status_wakes(Clock::now());
        assert!(fixture.actor.http_maintenance.status_wakes.is_empty());
        assert_eq!(watchers.result_status.borrow().is_some(), !late);
        assert!(forgets(&mut fixture).is_empty());
        assert!(fixture.complete_barrier().is_empty());
        assert_eq!(fixture.fence_of(STREAM_ID), Some(1));
        fixture.connector_frozen(1).await;
        fixture.connector_drained().await;
        fixture.connector_committed().await;
        fixture.retire_old_carrier().await;
        assert!(fixture.actor.flush_owner_stream_forgets(&key));
        assert_eq!(forgets(&mut fixture).len(), 1);
        assert!(!fixture.session().streams.contains_key(&STREAM_ID));
    }
}

#[tokio::test(start_paused = true)]
async fn m6_c427_unrelated_terminals_can_be_forgotten_immediately() {
    for case in [
        "fs",
        "response",
        "response-fin",
        "status-first",
        "peer-cancel",
        "no-reader",
    ] {
        let mut fixture = FreezeFixture::new(case, false);
        let operation = if case == "fs" {
            actor::FS_STREAM_OPERATION
        } else {
            actor::HTTP_FORWARD_STREAM_OPERATION
        };
        let watchers = attach_http_stream(&mut fixture, STREAM_ID, operation);
        let key = fixture.key.clone();
        assert!(
            fixture
                .actor
                .finish_http_stream(&key, STREAM_ID, OPERATION_ID)
        );
        drain_data(&mut fixture.old_rx);
        let generation = fixture.attempt.old_generation;
        let mut reason = STALE;
        let mut seq = 1;
        let mut retained = Some(watchers);
        match case {
            "fs" => {}
            "response" => {
                fixture
                    .connector_frame(Frame::data(key.epoch, generation, STREAM_ID, 1, 1, vec![1]))
                    .await;
                seq += 1;
            }
            "response-fin" => {
                fixture
                    .connector_frame(Frame::fin(key.epoch, generation, STREAM_ID, 1, 1))
                    .await;
                seq += 1;
            }
            "status-first" => deliver(&mut fixture, proof(&key)).await,
            "peer-cancel" => reason = tunnel_protocol::reset_reason::CANCELLED,
            "no-reader" => retained = None,
            _ => unreachable!(),
        }
        fixture
            .connector_frame(Frame::reset(
                key.epoch, generation, STREAM_ID, seq, 1, reason,
            ))
            .await;
        assert!(
            fixture.actor.http_maintenance.status_wakes.is_empty(),
            "{case}"
        );
        assert_eq!(forgets(&mut fixture).len(), 1, "{case}");
        assert!(
            !fixture.session().streams.contains_key(&STREAM_ID),
            "{case}"
        );
        if let Some(w) = retained {
            assert_eq!(
                w.peer_reset.borrow().as_ref().map(|peer| peer.reason),
                Some(reason)
            );
        }
    }
}

#[tokio::test(start_paused = true)]
async fn m6_c427_status_rearms_the_next_wait_without_bypassing_an_owed_ack() {
    let mut fixture = FreezeFixture::new("staggered-grace", false);
    let other = STREAM_ID + 2;
    fixture.add_stream(other);
    let first = attach_http(&mut fixture);
    let second = attach_http_stream(&mut fixture, other, actor::HTTP_FORWARD_STREAM_OPERATION);
    let key = fixture.key.clone();
    let generation = fixture.attempt.old_generation;
    let stale = tunnel_protocol::reset_reason::AUTHORIZATION_STALE;
    assert!(
        fixture
            .actor
            .finish_http_stream(&key, STREAM_ID, OPERATION_ID)
    );
    assert!(
        fixture
            .actor
            .finish_http_stream(&key, other, &format!("{OPERATION_ID}-{other}"))
    );
    drain_data(&mut fixture.old_rx);
    let writer = fixture.session().data_tx().cloned().expect("writer");
    while writer.try_send(DataOutbound::Close).is_ok() {}
    let start = tokio::time::Instant::now();
    fixture
        .connector_frame(Frame::reset(key.epoch, generation, STREAM_ID, 1, 1, stale))
        .await;
    tokio::time::advance(StdDuration::from_millis(100)).await;
    fixture
        .connector_frame(Frame::reset(key.epoch, generation, other, 1, 1, stale))
        .await;
    assert_eq!(fixture.session().owed_acks.len(), 2);
    assert_eq!(fixture.actor.http_maintenance.status_wakes.len(), 1);
    assert_eq!(
        fixture.actor.http_maintenance.status_wakes.armed_for(&key),
        Some(start + StdDuration::from_millis(500))
    );
    deliver(&mut fixture, proof(&key)).await;
    assert!(first.result_status.borrow().is_some());
    assert!(second.result_status.borrow().is_none());
    assert_eq!(fixture.actor.http_maintenance.status_wakes.len(), 1);
    assert_eq!(
        fixture.actor.http_maintenance.status_wakes.armed_for(&key),
        Some(start + StdDuration::from_millis(600))
    );
    assert!(FreezeFixture::stream_forgets(&fixture.drain_control()).is_empty());
    assert_eq!(fixture.session().streams.len(), 2);
    drain_data(&mut fixture.old_rx);
    fixture.actor.retry_owed_acks(&key);
    assert!(fixture.session().owed_acks.is_empty());
    assert!(fixture.actor.flush_owner_stream_forgets(&key));
    let released = FreezeFixture::stream_forgets(&fixture.drain_control());
    assert_eq!(released.len(), 1);
    assert_eq!(released[0].stream_id, STREAM_ID);
    tokio::time::advance(StdDuration::from_millis(500)).await;
    fixture
        .actor
        .service_http_status_wakes(tokio::time::Instant::now());
    assert!(fixture.actor.http_maintenance.status_wakes.is_empty());
    let released = FreezeFixture::stream_forgets(&fixture.drain_control());
    assert_eq!(released.len(), 1);
    assert_eq!(released[0].stream_id, other);
    assert!(second.result_status.borrow().is_none());
}

#[tokio::test]
async fn m6_c742_http_terminal_ack_is_nested_only_when_negotiated() {
    for terminal_ack in [false, true] {
        let mut fixture = FreezeFixture::new("terminal-ack-publication", false);
        let mut features = vec![tunnel_protocol::http_open::RECLAIM_FEATURE.to_owned()];
        if terminal_ack {
            features.push(tunnel_protocol::http_open::TERMINAL_ACK_FEATURE.to_owned());
        }
        fixture
            .actor
            .sessions
            .get_mut(&fixture.key.scope())
            .expect("fixture session")
            .http_reclaim = crate::actor::ReclaimWindow::negotiate(true, &features);
        let _watchers = attach_http(&mut fixture);
        let key = fixture.key.clone();
        let generation = fixture.attempt.old_generation;

        assert!(
            fixture
                .actor
                .finish_http_stream(&key, STREAM_ID, OPERATION_ID)
        );
        assert_eq!(sequenced(&drain_data(&mut fixture.old_rx)).len(), 1);
        fixture
            .connector_frame(Frame::fin(1, generation, STREAM_ID, 1, 1))
            .await;
        let (response, _closed) = oneshot::channel();
        fixture
            .actor
            .handle(actor::Command::CloseEchoStream {
                key: key.clone(),
                stream_id: STREAM_ID,
                operation_id: OPERATION_ID.to_owned(),
                cause: None,
                peer_admission: Default::default(),
                response,
            })
            .await;

        let messages = fixture.drain_control();
        if terminal_ack {
            let envelope = messages.into_iter().find_map(|message| match message {
                ControlMessage::HttpStreamForget(message) => Some(message),
                ControlMessage::StreamForget(_) => {
                    panic!("negotiated HTTP terminal ACK used legacy STREAM_FORGET")
                }
                _ => None,
            });
            let envelope = envelope.expect("nested HTTP terminal ACK was published");
            assert_eq!(envelope.ack.generation, generation);
            assert_eq!(envelope.ack.sequence, 1);
            assert_eq!(envelope.ack.received_bytes, 0);
        } else {
            assert!(
                messages
                    .iter()
                    .any(|message| matches!(message, ControlMessage::StreamForget(_)))
            );
            assert!(
                !messages
                    .iter()
                    .any(|message| matches!(message, ControlMessage::HttpStreamForget(_)))
            );
        }
    }
}

#[tokio::test]
async fn m6_c742_rejected_http_open_keeps_the_no_stream_forget_format() {
    let mut fixture = FreezeFixture::new("terminal-ack-rejected", true);
    let features = vec![
        tunnel_protocol::http_open::RECLAIM_FEATURE.to_owned(),
        tunnel_protocol::http_open::TERMINAL_ACK_FEATURE.to_owned(),
    ];
    fixture
        .actor
        .sessions
        .get_mut(&fixture.key.scope())
        .expect("fixture session")
        .http_reclaim = crate::actor::ReclaimWindow::negotiate(true, &features);
    let _watchers = attach_http(&mut fixture);
    fixture
        .connector_rejected_stream("OWNER_REJECTED", "synthetic rejection")
        .await;

    let messages = fixture.drain_control();
    assert!(
        messages
            .iter()
            .any(|message| matches!(message, ControlMessage::StreamForget(_)))
    );
    assert!(
        !messages
            .iter()
            .any(|message| matches!(message, ControlMessage::HttpStreamForget(_)))
    );
}

#[tokio::test]
async fn m6_c742_unary_forget_keeps_the_legacy_format() {
    let mut fixture = FreezeFixture::new("terminal-ack-unary", false);
    let features = vec![
        tunnel_protocol::http_open::RECLAIM_FEATURE.to_owned(),
        tunnel_protocol::http_open::TERMINAL_ACK_FEATURE.to_owned(),
    ];
    fixture
        .actor
        .sessions
        .get_mut(&fixture.key.scope())
        .expect("fixture session")
        .http_reclaim = crate::actor::ReclaimWindow::negotiate(true, &features);
    let (stream_id, _operation_id, _, mut receiver) =
        fixture.admit_unary_echo(super::UNARY_BODY).await;
    fixture.authorize_unary_echo(stream_id);
    let generation = fixture.attempt.old_generation;
    assert_eq!(sequenced(&drain_data(&mut fixture.old_rx)).len(), 2);
    fixture
        .connector_echo_response(stream_id, super::UNARY_REPLY, 1)
        .await;
    assert!(matches!(receiver.try_recv(), Ok(EchoOutcome::Success(_))));
    fixture
        .connector_frame(Frame::ack(1, generation, stream_id, 2))
        .await;

    let messages = fixture.drain_control();
    assert!(
        messages
            .iter()
            .any(|message| matches!(message, ControlMessage::StreamForget(_)))
    );
    assert!(
        !messages
            .iter()
            .any(|message| matches!(message, ControlMessage::HttpStreamForget(_)))
    );
}
