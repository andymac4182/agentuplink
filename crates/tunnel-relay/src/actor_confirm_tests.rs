//! M6-C955: the relay confirms an exit's small pieces together.
//! The connector side of the fixture is the real sequence state, with the
//! exit's limits on what it keeps unconfirmed.

use super::{Direction, Frame, FrameKind, HttpFixture, HttpRead, WINDOW};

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

/// An exit that said it can wait.
async fn waiting_exit() -> HttpFixture {
    let mut fixture = HttpFixture::new(1).await;
    set_together(&mut fixture, true);
    fixture
}

fn set_together(fixture: &mut HttpFixture, together: bool) {
    fixture
        .actor
        .sessions
        .get_mut(&fixture.key.scope())
        .expect("the session")
        .acks_together = together;
}

/// Released exits keep four frames of a stream with an ordinary window.
#[tokio::test]
async fn an_older_exit_hears_of_every_frame_at_once() {
    let mut fixture = HttpFixture::new(1).await;
    set_together(&mut fixture, false);
    for sequence in 1..=20 {
        let replies = pieces(&mut fixture, sequence..=sequence).await;
        assert_eq!(counts(&replies), (1, 0));
        assert_eq!(unconfirmed(&fixture), (0, 0));
    }
}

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
    assert!(
        fixture.drain_data().is_empty(),
        "an exit that has sent everything needs no more room"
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
