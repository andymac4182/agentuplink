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
    use super::super::{
        ControlMessage, DataOutbound, EPOCH, GENERATION, HttpRead, SequenceError, oneshot,
        pending_upload, reset_reason,
    };
    use super::*;

    impl HttpFixture {
        /// Leave the request half open so DATA, FIN and RESET can carry receipts.
        async fn duplex(count: usize) -> Self {
            let mut f = Self::new(0).await;
            set_growth(&mut f, true);
            for index in 0..count {
                let registration = f.admit_http(index).await;
                f.registrations.push(registration);
            }
            f
        }

        async fn held_responses(count: usize) -> Self {
            let mut f = Self::duplex(count).await;
            for index in 0..count {
                let frame = Frame::data(EPOCH, GENERATION, index as u64 + 1, 1, 0, PIECE.to_vec());
                f.connectors[index]
                    .send_frame(Direction::ConnectorToRelay, &frame)
                    .unwrap();
                f.inbound(frame).await;
            }
            assert!(f.data_rx.is_empty(), "writer had room at receipt");
            f
        }

        async fn blocked_acks(count: usize) -> Self {
            let mut f = Self::held_responses(count).await;
            f.fill_data_writer();
            f.actor.tick().await;
            let session = &f.actor.sessions[&f.key.scope()];
            assert_eq!(session.owed_acks.len(), count);
            assert!(session.owed_acks.values().all(|owed| owed.sequence == 1));
            assert!(session.flow_control_owed_deadline.is_armed());
            f
        }

        fn free_writer_slot(&mut self) {
            assert_eq!(self.data_rx.capacity(), 0);
            assert!(matches!(self.data_rx.try_recv(), Ok(DataOutbound::Close)));
            assert_eq!(self.data_rx.capacity(), 1);
        }

        /// Use the same monotonic deadline override as M6-C160. A cleared
        /// deadline stays idle even when the original window elapses.
        fn expire_owed_window(&mut self) {
            let session = self.actor.session_mut(&self.key).unwrap();
            if session.flow_control_owed_deadline.is_armed() {
                session
                    .flow_control_owed_deadline
                    .set(Some(std::time::Instant::now()));
            }
        }

        fn upload_chunk(&mut self, body: &[u8]) {
            let operation = self.registration(1).base.operation_id.clone();
            let (tx, mut rx) = oneshot::channel();
            self.actor
                .write_echo_stream(self.key.clone(), 1, operation, body.to_vec(), tx);
            assert!(rx.try_recv().expect("immediate write reply").is_ok());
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
        // Flush the ACKs before the tick also returns the earlier read credit.
        assert_eq!(f.actor.flush_batched_acks(&f.key), Ok(true));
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
        let mut f = HttpFixture::held_responses(2).await;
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
    async fn a_receipt_in_the_only_writer_slot_clears_the_owed_ack_before_timeout() {
        for kind in [FrameKind::Fin, FrameKind::Data, FrameKind::Reset] {
            let mut f = HttpFixture::blocked_acks(1).await;
            let operation = f.registration(1).base.operation_id.clone();
            f.free_writer_slot();
            match kind {
                FrameKind::Fin => assert!(f.actor.finish_http_stream(&f.key, 1, &operation)),
                FrameKind::Data => f.write_request(1).await,
                FrameKind::Reset => assert!(
                    f.actor
                        .reset_http_stream(&f.key, 1, &operation, reset_reason::CANCELLED)
                        .accepted
                ),
                _ => unreachable!(),
            }
            assert_eq!(
                f.data_rx.capacity(),
                0,
                "keep the queue full through expiry"
            );
            let disarmed_at_handoff = f.actor.sessions[&f.key.scope()]
                .flow_control_owed_deadline
                .is_idle();
            f.expire_owed_window();
            f.actor.tick().await;
            let session = f
                .actor
                .session_for(&f.key)
                .expect("covered ACK cannot fence the session");
            assert!(disarmed_at_handoff, "the next tick must not be needed");
            assert!(session.owed_acks.is_empty());
            assert!(session.flow_control_owed_deadline.is_idle());
            let frames = f.drain_data();
            let [sent] = frames.as_slice() else {
                panic!("expected just the frame carrying the receipt");
            };
            assert_eq!((sent.kind, sent.stream_id, sent.ack), (kind, 1, 1));
            if kind == FrameKind::Reset {
                assert_eq!(sent.reset_reason().unwrap(), Some(reset_reason::CANCELLED));
            }
            f.connectors[0]
                .receive_frame(Direction::RelayToConnector, sent)
                .unwrap();
            assert_eq!(unconfirmed(&f), (0, 0));
            f.actor.tick().await;
            assert!(f.drain_data().is_empty(), "no duplicate receipt");
        }
    }

    #[tokio::test]
    async fn only_paying_real_debt_restarts_the_window_for_an_owed_sibling() {
        let mut f = HttpFixture::blocked_acks(2).await;
        f.expire_owed_window();
        f.free_writer_slot();
        f.write_request(1).await;
        let session = &f.actor.sessions[&f.key.scope()];
        assert_eq!(session.owed_acks.len(), 1);
        assert_eq!(session.owed_acks[&2].sequence, 1);
        let deadline = session.flow_control_owed_deadline.deadline().unwrap();
        assert!(deadline > std::time::Instant::now());

        // Another frame on stream 1 pays nothing. Stream 2 still gets its
        // original receipt on the next free slot, with no extra extension.
        f.free_writer_slot();
        let operation = f.registration(1).base.operation_id.clone();
        assert!(f.actor.finish_http_stream(&f.key, 1, &operation));
        assert_eq!(
            f.actor.sessions[&f.key.scope()]
                .flow_control_owed_deadline
                .deadline(),
            Some(deadline)
        );
        f.free_writer_slot();
        f.actor.tick().await;
        let session = &f.actor.sessions[&f.key.scope()];
        assert!(session.owed_acks.is_empty());
        assert!(session.flow_control_owed_deadline.is_idle());
        assert!(matches!(f.drain_data().as_slice(), [data, fin, ack]
            if data.kind == FrameKind::Data && fin.kind == FrameKind::Fin
                && ack.kind == FrameKind::Ack && ack.stream_id == 2 && ack.ack == 1));
    }

    #[tokio::test]
    async fn an_empty_write_and_a_refused_fin_cannot_cancel_the_owed_ack_timeout() {
        let mut f = HttpFixture::blocked_acks(1).await;
        f.upload_chunk(&[]);
        let operation = f.registration(1).base.operation_id.clone();
        assert!(!f.actor.finish_http_stream(&f.key, 1, &operation));
        assert_eq!(f.actor.sessions[&f.key.scope()].owed_acks[&1].sequence, 1);
        f.expire_owed_window();
        f.actor.tick().await;
        assert!(f.actor.session_for(&f.key).is_none());
        assert_eq!(
            f.actor
                .session_terminal_events
                .back()
                .map(|event| event.reason),
            Some(super::super::super::FLOW_CONTROL_UNDELIVERABLE)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn full_duplex_ack_wakes_write_129_before_the_exit_poll() {
        let mut f = HttpFixture::duplex(1).await;
        let start = tokio::time::Instant::now();
        let response = Direction::ConnectorToRelay;
        let request = Direction::RelayToConnector;
        let data = |seq| Frame::data(EPOCH, GENERATION, 1, seq, 0, vec![7; 32]);
        for seq in 1..=128 {
            f.connectors[0].send_frame(response, &data(seq)).unwrap();
        }
        let write = data(129);
        assert!(matches!(
            f.connectors[0].send_frame(response, &write),
            Err(SequenceError::ReplayBufferFull { frames: 128, .. })
        ));
        let mut parked = Some(write);

        // Only 4 KiB of response credit used. The existing exit applies all
        // receipts, but only ACK or WINDOW_UPDATE retries a parked HTTP write.
        let upload = pending_upload(4096);
        let mut chunks = upload.chunks_exact(128);
        let mut acks = Vec::new();
        for seq in 1..=128 {
            f.inbound(data(seq)).await;
            assert_eq!(f.take_chunk(1).await, [7; 32]);
            if seq.is_multiple_of(4) {
                f.upload_chunk(chunks.next().unwrap());
            }
            for frame in f.drain_data() {
                let exit = &mut f.connectors[0];
                assert_eq!(frame.ack, seq);
                exit.receive_frame(request, &frame).unwrap();
                match frame.kind {
                    FrameKind::Data => exit.mark_delivered(request, frame.sequence).unwrap(),
                    FrameKind::Ack => {
                        acks.push(seq);
                        if let Some(write) = parked.take() {
                            exit.send_frame(response, &write).unwrap();
                        }
                    }
                    _ => panic!("unexpected feedback: {:?}", frame.kind),
                }
            }
            if seq == 4 {
                assert_eq!(f.connectors[0].direction(response).peer_acked(), 4);
                assert!(parked.is_some());
            }
            if seq == 8 {
                assert_eq!(f.connectors[0].direction(response).last_emitted(), 129);
            }
        }
        assert_eq!(acks, (8u64..=128).step_by(8).collect::<Vec<_>>());
        assert_eq!(f.connectors[0].direction(request).recv_contiguous(), 32);
        assert_eq!(unconfirmed(&f), (1, 32));
        assert_eq!(tokio::time::Instant::now(), start);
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
