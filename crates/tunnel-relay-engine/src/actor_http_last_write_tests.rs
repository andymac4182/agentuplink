//! A request whose last DATA and FIN reached the pump together. Drive the
//! actor one command at a time so an extra write, FIN or RESET is observable.

use super::*;
use crate::actor::Command;
use std::task::Poll;
use tunnel_http_bridge::{OutboundEnd, channel, pump_outbound};

async fn last_write(
    fixture: &FreezeFixture,
) -> (
    impl Future<Output = OutboundEnd> + use<>,
    mpsc::Receiver<Command>,
) {
    let (writer, commands) = pump_for_fixture(fixture);
    let (bridge, rx, _) = channel(128);
    bridge.send_data(vec![1; 128].into()).await.unwrap();
    bridge.finish().unwrap();
    drop(bridge);
    (pump_outbound(rx, writer), commands)
}

#[tokio::test]
async fn http_last_write_waits_for_room_and_follows_the_rotation_fence() {
    let mut fixture = FreezeFixture::new("last-rotate", false);
    let _watchers = attach_http(&mut fixture);
    let budget = fixture.session().queue_budget.clone();
    let held = budget.data_limit() - budget.used();
    assert!(budget.reserve_data(held));
    let (pump, mut commands) = last_write(&fixture).await;
    tokio::pin!(pump);
    assert!(futures_util::poll!(pump.as_mut()).is_pending());
    fixture.actor.handle(commands.try_recv().unwrap()).await;
    assert!(futures_util::poll!(pump.as_mut()).is_pending());
    assert_eq!(fixture.relay_last_emitted(), 0);
    assert!(commands.is_empty());

    fixture.quiesce();
    assert!(fixture.complete_barrier().is_empty());
    budget.release(held);
    assert!(futures_util::poll!(pump.as_mut()).is_pending());
    fixture.actor.handle(commands.try_recv().unwrap()).await;
    assert_eq!(fixture.stream().pending_record_bytes, 128);
    assert_eq!(fixture.stream().pending_terminal, None);
    fixture.connector_frozen(0).await;
    fixture.connector_drained().await;
    assert!(sequenced(&drain_data(&mut fixture.old_rx)).is_empty());
    assert!(futures_util::poll!(pump.as_mut()).is_pending());
    fixture.connector_committed().await;
    assert_eq!(
        futures_util::poll!(pump.as_mut()),
        Poll::Ready(OutboundEnd::Finished)
    );
    assert!(commands.is_empty());
    let generation = fixture.attempt.new_generation;
    assert_eq!(
        sequenced(&drain_data(&mut fixture.candidate_rx)),
        [
            (FrameKind::Data, 1, generation),
            (FrameKind::Fin, 2, generation)
        ]
    );
    assert!(sequenced(&drain_data(&mut fixture.old_rx)).is_empty());
    assert_eq!(fixture.stream().send_bytes, 128);
}

#[tokio::test]
async fn http_last_write_uses_a_separate_fin_when_data_took_the_last_slot() {
    for drain_before_fin in [false, true] {
        let mut fixture = FreezeFixture::new("last-pressure", false);
        let _watchers = attach_http(&mut fixture);
        let writer = fixture.session().data_tx().unwrap().clone();
        while writer.capacity() > 1 {
            writer.try_send(DataOutbound::Close).unwrap();
        }
        let (pump, mut commands) = last_write(&fixture).await;
        tokio::pin!(pump);
        assert!(futures_util::poll!(pump.as_mut()).is_pending());
        fixture.actor.handle(commands.try_recv().unwrap()).await;
        assert_eq!(fixture.relay_last_emitted(), 1);
        assert!(!fixture.stream().http.as_ref().unwrap().local_terminal());
        assert!(futures_util::poll!(pump.as_mut()).is_pending());
        let fin = commands.try_recv().unwrap();
        assert!(matches!(fin, Command::FinishHttpStream { .. }));
        let mut frames = Vec::new();
        if drain_before_fin {
            frames.extend(drain_data(&mut fixture.old_rx));
        }
        fixture.actor.handle(fin).await;
        let expected = if drain_before_fin {
            OutboundEnd::Finished
        } else {
            // A refused FIN is retained for ordered retry. Only refused
            // DATA would require the pump to send RESET.
            assert_eq!(fixture.stream().pending_terminal, Some(Terminal::Fin));
            frames.extend(drain_data(&mut fixture.old_rx));
            fixture.actor.retry_failed_terminals(&fixture.key);
            OutboundEnd::CarrierClosed
        };
        assert_eq!(futures_util::poll!(pump.as_mut()), Poll::Ready(expected));
        assert!(commands.is_empty());
        frames.extend(drain_data(&mut fixture.old_rx));
        let generation = fixture.attempt.old_generation;
        assert_eq!(
            sequenced(&frames),
            [
                (FrameKind::Data, 1, generation),
                (FrameKind::Fin, 2, generation)
            ]
        );
        assert_eq!(fixture.stream().pending_terminal, None);
    }
}

#[tokio::test]
async fn http_last_write_dropped_while_parked_never_adds_a_fin() {
    let mut fixture = FreezeFixture::new("last-dropped", false);
    let _watchers = attach_http(&mut fixture);
    let writer = fixture.session().data_tx().unwrap().clone();
    while writer.try_send(DataOutbound::Close).is_ok() {}
    let (pump, mut commands) = last_write(&fixture).await;
    let mut pump = Box::pin(pump);
    assert!(futures_util::poll!(&mut pump).is_pending());
    fixture.actor.handle(commands.try_recv().unwrap()).await;
    assert_eq!(fixture.stream().pending_record_bytes, 128);
    drop(pump);
    assert!(sequenced(&drain_data(&mut fixture.old_rx)).is_empty());
    fixture.actor.retry_writer_held_http();
    assert_eq!(
        sequenced(&drain_data(&mut fixture.old_rx)),
        [(FrameKind::Data, 1, fixture.attempt.old_generation)]
    );
    assert!(!fixture.stream().http.as_ref().unwrap().local_terminal());
    assert!(commands.is_empty());
}

#[tokio::test]
async fn http_last_write_reset_after_fin_follows_the_parked_request() {
    use tunnel_http_bridge::{Execution, HttpErrorCode, ResetDetail};

    let mut fixture = FreezeFixture::new("last-reset", false);
    let _watchers = attach_http(&mut fixture);
    let queue = fixture.session().data_tx().unwrap().clone();
    while queue.try_send(DataOutbound::Close).is_ok() {}
    let (writer, mut commands) = pump_for_fixture(&fixture);
    let (bridge, rx, _) = channel(128);
    bridge.send_data(vec![1; 128].into()).await.unwrap();
    bridge.finish().unwrap();
    let pump = pump_outbound(rx, writer);
    tokio::pin!(pump);
    assert!(futures_util::poll!(pump.as_mut()).is_pending());
    fixture.actor.handle(commands.try_recv().unwrap()).await;
    assert_eq!(fixture.stream().pending_record_bytes, 128);

    let detail = ResetDetail {
        code: HttpErrorCode::Cancelled,
        execution: Execution::Unknown,
    };
    assert!(bridge.reset(detail));
    assert!(futures_util::poll!(pump.as_mut()).is_pending());
    assert!(commands.is_empty());
    assert!(sequenced(&drain_data(&mut fixture.old_rx)).is_empty());
    fixture.actor.retry_writer_held_http();
    assert!(futures_util::poll!(pump.as_mut()).is_pending());
    let reset = commands.try_recv().unwrap();
    assert!(matches!(reset, Command::ResetHttpStream { .. }));
    fixture.actor.handle(reset).await;
    assert_eq!(
        futures_util::poll!(pump.as_mut()),
        Poll::Ready(OutboundEnd::Reset(detail))
    );
    let generation = fixture.attempt.old_generation;
    assert_eq!(
        sequenced(&drain_data(&mut fixture.old_rx)),
        [
            (FrameKind::Data, 1, generation),
            (FrameKind::Fin, 2, generation),
            (FrameKind::Reset, 3, generation)
        ]
    );
    assert!(commands.is_empty());
}

#[tokio::test]
async fn http_last_write_refused_data_still_resets_without_a_fin() {
    let mut fixture = FreezeFixture::new("last-refused", false);
    let _watchers = attach_http(&mut fixture);
    fixture
        .actor
        .session_mut(&fixture.key)
        .unwrap()
        .streams
        .get_mut(&STREAM_ID)
        .unwrap()
        .grant
        .valid_until = Utc::now() - Duration::seconds(1);
    let (pump, mut commands) = last_write(&fixture).await;
    tokio::pin!(pump);
    assert!(futures_util::poll!(pump.as_mut()).is_pending());
    fixture.actor.handle(commands.try_recv().unwrap()).await;
    assert!(fixture.old_rx.is_empty());
    assert!(futures_util::poll!(pump.as_mut()).is_pending());
    let reset = commands.try_recv().unwrap();
    assert!(matches!(reset, Command::ResetHttpStream { .. }));
    fixture.actor.handle(reset).await;
    assert_eq!(
        futures_util::poll!(pump.as_mut()),
        Poll::Ready(OutboundEnd::CarrierClosed)
    );
    assert_eq!(
        sequenced(&drain_data(&mut fixture.old_rx)),
        [(FrameKind::Reset, 1, fixture.attempt.old_generation)]
    );
    assert!(commands.is_empty());
}
