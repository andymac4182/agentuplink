//! M6-C955: the relay confirms an exit's small pieces together.
//! The fixture uses the real sequence machine on both sides. It sets the
//! negotiated growth result directly and does not exercise the handshake.

use super::{Direction, Frame, FrameKind, HttpFixture, WINDOW};

const PIECE: [u8; 200] = [7; 200];

fn counts(frames: &[Frame]) -> (usize, usize) {
    let of = |kind| frames.iter().filter(|it| it.kind == kind).count();
    (of(FrameKind::Ack), of(FrameKind::WindowUpdate))
}

fn unconfirmed(fixture: &HttpFixture) -> (usize, usize) {
    let sent = fixture.connectors[0].direction(Direction::ConnectorToRelay);
    let frames = sent.last_emitted() - sent.peer_acked();
    (usize::try_from(frames).unwrap(), sent.replay_bytes())
}

/// Send pieces that the caller reads at once, and give the replies back to
/// the exit.
async fn pieces(fixture: &mut HttpFixture, numbers: std::ops::RangeInclusive<u64>) -> Vec<Frame> {
    let mut replies = Vec::new();
    for sequence in numbers {
        replies.extend(fixture.response_data(1, sequence, &PIECE).await);
        assert_eq!(fixture.take_chunk(1).await, PIECE);
        for reply in fixture.drain_data() {
            fixture.connectors[0]
                .receive_frame(Direction::RelayToConnector, &reply)
                .expect("valid relay reply");
            replies.push(reply);
        }
    }
    replies
}

/// Exercise the relay after the existing small-256 negotiation. The fixture
/// uses a 128 KiB response window and a 128-frame connector replay table.
#[cfg(feature = "relay-confirmation-batching")]
async fn waiting_exit() -> HttpFixture {
    let mut fixture = HttpFixture::new(1).await;
    set_growth(&mut fixture, true);
    fixture
}

fn set_growth(fixture: &mut HttpFixture, growth: bool) {
    fixture
        .actor
        .sessions
        .get_mut(&fixture.key.scope())
        .expect("the session")
        .http_response_growth = growth;
}

#[tokio::test]
async fn batching_requires_both_the_build_feature_and_negotiated_growth() {
    for growth in [false, true] {
        let mut fixture = HttpFixture::new(1).await;
        set_growth(&mut fixture, growth);
        if cfg!(feature = "relay-confirmation-batching") && growth {
            assert!(pieces(&mut fixture, 1..=1).await.is_empty());
            assert_eq!(unconfirmed(&fixture), (1, PIECE.len()));
            continue;
        }
        for sequence in 1..=20 {
            let replies = pieces(&mut fixture, sequence..=sequence).await;
            assert_eq!(counts(&replies), (1, 1));
            assert_eq!(replies[0].ack, sequence);
            assert_eq!(
                replies[1].window,
                WINDOW as u64 + sequence * PIECE.len() as u64
            );
            assert_eq!(unconfirmed(&fixture), (0, 0));
        }
    }
}

#[cfg(feature = "relay-confirmation-batching")]
mod batching {
    use super::super::{ControlMessage, EPOCH, GENERATION, HttpRead, reset_reason};
    use super::*;

    #[tokio::test]
    async fn small_pieces_are_confirmed_together() {
        let mut fixture = waiting_exit().await;
        let mut replies = Vec::new();
        for sequence in 1..=100 {
            replies.extend(pieces(&mut fixture, sequence..=sequence).await);
            assert!(unconfirmed(&fixture).0 < 8, "the exit keeps few of them");
        }
        // 20,000 bytes of a window of 128 KiB: one update, at an eighth of it.
        assert_eq!(counts(&replies), (12, 1));
        assert_eq!(unconfirmed(&fixture), (4, 800));

        // The stream is quiet: its next tick leaves nothing open.
        fixture.actor.tick().await;
        let last = fixture.drain_data();
        assert_eq!(counts(&last), (1, 1));
        for reply in &last {
            fixture.connectors[0]
                .receive_frame(Direction::RelayToConnector, reply)
                .expect("valid relay reply");
        }
        assert_eq!(unconfirmed(&fixture), (0, 0));
        assert_eq!(
            fixture.connectors[0]
                .direction(Direction::ConnectorToRelay)
                .send_credit(),
            (WINDOW + 100 * PIECE.len()) as u64
        );
        fixture.actor.tick().await;
        assert!(
            fixture.drain_data().is_empty(),
            "and the one after is silent"
        );
    }

    #[tokio::test]
    async fn the_end_of_an_answer_is_confirmed_at_once_and_takes_the_rest_along() {
        let mut fixture = waiting_exit().await;
        assert_eq!(pieces(&mut fixture, 1..=3).await, []);
        let fin = Frame::fin(fixture.key.epoch, fixture.carrier.generation, 1, 4, 2);
        fixture.connectors[0]
            .send_frame(Direction::ConnectorToRelay, &fin)
            .expect("the exit ends its answer");
        fixture.inbound(fin).await;
        let replies = fixture.drain_data();
        assert!(
            matches!(replies.as_slice(), [ack] if ack.kind == FrameKind::Ack && ack.ack == 4),
            "{replies:?}"
        );
        assert_eq!(fixture.read(1).await, Ok(HttpRead::Fin));
        fixture.actor.tick().await;
        assert!(
            fixture.drain_data().is_empty(),
            "FIN cancels even the credit left from earlier reads"
        );
    }

    #[tokio::test]
    async fn a_frame_that_comes_twice_is_confirmed_at_once() {
        let mut fixture = waiting_exit().await;
        assert_eq!(pieces(&mut fixture, 1..=2).await, []);
        // The exit sends again what it doesn't know to have arrived.
        let again = Frame::data(
            fixture.key.epoch,
            fixture.carrier.generation,
            1,
            2,
            2,
            PIECE.to_vec(),
        );
        fixture.inbound(again).await;
        let replies = fixture.drain_data();
        assert!(matches!(replies.as_slice(), [ack] if ack.kind == FrameKind::Ack && ack.ack == 2));
    }

    #[tokio::test]
    async fn a_window_that_one_frame_fills_returns_every_byte() {
        // A payload of the largest size must fit again after each read, or an
        // exit that can't split it would wait for the tick.
        let mut fixture = waiting_exit().await;
        fixture
            .actor
            .sessions
            .get_mut(&fixture.key.scope())
            .and_then(|session| session.streams.get_mut(&1))
            .and_then(|stream| stream.http.as_mut())
            .expect("the stream")
            .set_receive_window_for_test(tunnel_protocol::MAX_PAYLOAD_LEN);
        let replies = pieces(&mut fixture, 1..=5).await;
        assert_eq!(counts(&replies).1, 5);
    }

    #[tokio::test]
    async fn a_gap_and_its_closure_ack_only_the_contiguous_prefix_of_that_stream() {
        let mut f = HttpFixture::new(2).await;
        set_growth(&mut f, true);
        assert!(f.response_data(2, 1, &PIECE).await.is_empty());
        assert!(f.response_data(1, 1, &PIECE).await.is_empty());
        let data = |sequence| Frame::data(EPOCH, GENERATION, 1, sequence, 2, PIECE.to_vec());
        let direction = Direction::ConnectorToRelay;
        for seq in [2, 3] {
            f.connectors[0].send_frame(direction, &data(seq)).unwrap();
        }
        for (seq, through) in [(3, 1), (2, 3)] {
            f.inbound(data(seq)).await;
            let replies = f.drain_data();
            assert!(matches!(
                replies.as_slice(),
                [ack] if ack.kind == FrameKind::Ack && ack.stream_id == 1 && ack.ack == through
            ));
            f.connectors[0]
                .receive_frame(Direction::RelayToConnector, &replies[0])
                .unwrap();
        }
        assert_eq!(unconfirmed(&f), (0, 0));
        assert_eq!(f.connectors[1].direction(direction).peer_acked(), 0);
        f.actor.tick().await;
        assert!(matches!(
            f.drain_data().as_slice(),
            [ack] if ack.kind == FrameKind::Ack && ack.stream_id == 2 && ack.ack == 1
        ));
        assert_eq!(
            f.session_budget().0,
            4 * PIECE.len(),
            "an ACK leaves unread bytes charged"
        );
    }

    #[tokio::test]
    async fn a_full_writer_owes_one_cumulative_ack_and_returns_credit_once() {
        let mut f = waiting_exit().await;
        assert!(pieces(&mut f, 1..=7).await.is_empty());
        f.fill_data_writer();
        for sequence in 8..=9 {
            f.send_response_chunk(1, sequence, &PIECE).await;
            let owed = &f.actor.sessions[&f.key.scope()].owed_acks;
            assert_eq!(owed.len(), 1);
            assert_eq!(owed[&1].sequence, sequence);
        }
        assert!(f.drain_data().is_empty());
        f.maintain_http().await;
        let replies = f.drain_data();
        assert!(matches!(replies.as_slice(), [ack] if ack.kind == FrameKind::Ack && ack.ack == 9));
        f.connectors[0]
            .receive_frame(Direction::RelayToConnector, &replies[0])
            .unwrap();
        assert_eq!(unconfirmed(&f), (0, 0));
        for _ in 8..=9 {
            assert_eq!(f.take_chunk(1).await, PIECE);
        }
        f.actor.tick().await;
        assert!(matches!(
            f.drain_data().as_slice(),
            [update] if update.kind == FrameKind::WindowUpdate
                && update.window == (WINDOW + 9 * PIECE.len()) as u64
        ));
        f.actor.tick().await;
        assert!(f.drain_data().is_empty());
        assert_eq!(f.session_budget().0, 0);
    }

    #[tokio::test]
    async fn a_reset_covers_waiting_data_without_returning_unread_credit() {
        let mut f = waiting_exit().await;
        assert!(f.response_data(1, 1, &PIECE).await.is_empty());
        f.inbound(Frame::reset(
            EPOCH,
            GENERATION,
            1,
            2,
            2,
            reset_reason::ADAPTER_FAILURE,
        ))
        .await;
        let replies = f.drain_data();
        assert!(matches!(replies.as_slice(), [ack] if ack.kind == FrameKind::Ack && ack.ack == 2));
        assert!(f.drain_control().iter().any(|message| {
            matches!(message, ControlMessage::StreamForget(forget) if forget.stream_id == 1)
        }));
        assert_eq!(f.session_budget().0, 0);
    }

    #[tokio::test]
    async fn an_outbound_frame_carries_only_its_own_streams_waiting_ack() {
        let mut f = HttpFixture::new(0).await;
        set_growth(&mut f, true);
        for index in 0..2 {
            let registration = f.admit_http(index).await;
            f.registrations.push(registration);
            f.inbound(Frame::data(
                EPOCH,
                GENERATION,
                index as u64 + 1,
                1,
                0,
                PIECE.to_vec(),
            ))
            .await;
        }
        assert!(f.drain_data().is_empty());
        f.write_request(1).await;
        assert!(matches!(
            f.drain_data().as_slice(),
            [data] if data.kind == FrameKind::Data && data.stream_id == 1 && data.ack == 1
        ));
        f.actor.tick().await;
        assert!(matches!(
            f.drain_data().as_slice(),
            [ack] if ack.kind == FrameKind::Ack && ack.stream_id == 2 && ack.ack == 1
        ));
    }

    #[tokio::test]
    async fn held_receipt_and_credit_follow_the_active_generation_once() {
        let mut f = waiting_exit().await;
        assert!(pieces(&mut f, 1..=3).await.is_empty());
        let session = f.actor.session_mut(&f.key).unwrap();
        session.active_carrier = None;
        assert_eq!(f.actor.flush_batched_acks(&f.key), Ok(false));
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        let session = f.actor.session_mut(&f.key).unwrap();
        session.generation = GENERATION + 1;
        session.connection_id = "replacement".into();
        session.attach_data_for_test(tx);
        assert_eq!(f.actor.flush_batched_acks(&f.key), Ok(true));
        f.actor.reissue_receive_credit_after_recovery(&f.key);
        assert!(f.drain_data().is_empty(), "the old carrier is silent");
        f.data_rx = rx;
        let replies = f.drain_data();
        assert!(matches!(
            replies.as_slice(),
            [ack, credit] if ack.kind == FrameKind::Ack && ack.ack == 3
                && ack.generation == GENERATION + 1 && credit.kind == FrameKind::WindowUpdate
                && credit.generation == GENERATION + 1
                && credit.window == (WINDOW + 3 * PIECE.len()) as u64
        ));
        f.actor.tick().await;
        assert!(f.drain_data().is_empty());
    }
}
