//! Exercise both orders of the independent control and data carriers, with
//! the same actor and catalog lookup used by the ordinary HTTP fixture.

use super::*;
use crate::actor::{
    Command, FS_STREAM_OPERATION, HttpAdmission, Reservations, TERMINAL_STREAM_CHALLENGE_REASON,
};
use tunnel_protocol::{Open, Rejected, http_open};

#[tokio::test]
async fn short_http_request_between_samples_restarts_idle_park_window() {
    let mut fixture = HttpFixture::new(0).await;
    let key = fixture.key.clone();
    crate::actor::stream_identity_tests::enable_active_rotation(&mut fixture.actor, &key);
    fixture.actor.options.idle_data_park_seconds = 60;
    fixture.actor.session_mut(&key).unwrap().idle_park =
        crate::actor::idle_park::SessionPark::selected(true);

    let idle_start = std::time::Instant::now();
    let park_after = StdDuration::from_secs(60);
    let old_deadline = idle_start + park_after;
    fixture.actor.maintain_idle_parks(idle_start);
    fixture
        .actor
        .maintain_idle_parks(old_deadline - StdDuration::from_millis(500));
    assert!(fixture.drain_control().is_empty());

    // Drive the ordinary HTTP OPEN, authorization, response and reclamation
    // while the maintenance sampler is between ticks.
    let registration = fixture.admit_http(0).await;
    let stream_id = registration.base.stream_id;
    let operation_id = registration.base.operation_id.clone();
    fixture.registrations.push(registration);
    fixture.send_request(stream_id).await;
    let mut reply = Vec::new();
    encode_response_head(
        &ResponseHead {
            status: 204,
            headers: Vec::new(),
            body_length: Some(0),
        },
        &ResponsePolicy::new(1024).unwrap(),
        Method::Get,
        &mut reply,
    )
    .unwrap();
    reply.extend_from_slice(&END_RECORD);
    fixture.response_data(stream_id, 1, &reply).await;
    assert_eq!(fixture.read_chunk(stream_id).await, reply);
    let mut fin = fixture.read(stream_id);
    fixture
        .inbound(Frame::fin(EPOCH, GENERATION, stream_id, 2, 2))
        .await;
    assert_eq!(fin.try_recv(), Ok(HttpRead::Fin));
    let (response, closed) = oneshot::channel();
    fixture
        .actor
        .handle(Command::CloseEchoStream {
            key: key.clone(),
            stream_id,
            operation_id,
            cause: None,
            peer_admission: Default::default(),
            response,
        })
        .await;
    assert!(closed.await.expect("stream close"));
    assert!(matches!(
        fixture.drain_control().as_slice(),
        [ControlMessage::StreamForget(forget)] if forget.stream_id == stream_id
    ));
    assert!(fixture.actor.sessions[&key.scope()].streams.is_empty());

    fixture.actor.maintain_idle_parks(old_deadline);
    assert!(fixture.drain_control().is_empty(), "old idle deadline");
    let new_deadline = old_deadline + park_after;
    fixture
        .actor
        .maintain_idle_parks(new_deadline - StdDuration::from_millis(1));
    assert!(
        fixture.drain_control().is_empty(),
        "new idle window still running"
    );
    fixture.actor.maintain_idle_parks(new_deadline);
    assert!(matches!(
        fixture.drain_control().as_slice(),
        [ControlMessage::DataPark(park)] if park.generation == GENERATION
    ));
}

impl HttpFixture {
    fn enable_reclaim(&mut self) {
        self.actor.options.limits.max_streams_per_device = crate::HTTP_OPEN_SMALL_256_STREAMS;
        let session = self.actor.session_mut(&self.key).unwrap();
        session.http_openings = Reservations::negotiated_profile(true, true);
        session.http_reclaim =
            crate::actor::ReclaimWindow::negotiate(true, &[http_open::RECLAIM_FEATURE.to_owned()]);
    }

    fn reclaimed(&self, stream_ids: &[u64]) -> ControlMessage {
        ControlMessage::StreamReclaimed(tunnel_protocol::StreamReclaimed {
            message_id: wire::random_token(),
            session_id: self.key.session_id.clone(),
            epoch: EPOCH,
            stream_ids: stream_ids.to_vec(),
        })
    }

    fn renewed_offer(&self, id: &str, stream_id: u64) -> ControlMessage {
        ControlMessage::HttpOpenOffer(tunnel_protocol::HttpOpenOffer {
            message_id: id.to_owned(),
            session_id: self.key.session_id.clone(),
            epoch: EPOCH,
            generation: GENERATION,
            stream_id,
        })
    }

    async fn reserved_read() -> (Self, Open, Command) {
        let mut fixture = Self::new(1).await;
        let mut offers = Reservations::negotiated(true);
        let mut previous = Opened::new(
            "prior",
            "request",
            &fixture.key.session_id,
            EPOCH,
            1,
            "op",
            4096,
            4096,
        );
        previous.http_open_generation = Some(GENERATION);
        offers.observe(&previous, GENERATION, std::time::Instant::now());
        fixture
            .actor
            .session_mut(&fixture.key)
            .unwrap()
            .http_openings = offers;
        let HttpAdmission::Admitted(registration) = fixture
            .start_http_request(1, crate::actor::HttpOpening::BodylessRead)
            .await
            .unwrap()
        else {
            panic!("reserved stream must be admitted locally");
        };
        fixture.registrations.push(*registration);
        let ControlMessage::Open(open) = fixture.recv_control().await else {
            panic!("expected OPEN");
        };
        assert_eq!(open.stream_id, 2);
        assert_eq!(
            open.metadata[http_open::BODYLESS_READ_KEY],
            http_open::BODYLESS_READ
        );
        assert_eq!(open.metadata[http_open::RESERVATION], "prior");
        assert!(fixture.stream(2).authorization_in_flight);
        assert!(fixture.stream(2).admission.open_pending());
        let command = tokio::time::timeout(StdDuration::from_secs(2), fixture.actor.rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(command, Command::ChallengeAuthorized { .. }));
        (fixture, open, command)
    }

    async fn acknowledge_read(&mut self, open: &Open) {
        let mut reply = Opened::new(
            "newer",
            &open.message_id,
            &self.key.session_id,
            EPOCH,
            open.stream_id,
            &open.operation_id,
            open.initial_receive_window,
            open.initial_send_window,
        );
        reply.http_open_generation = Some(GENERATION);
        self.actor
            .inbound_control(self.key.clone(), ControlMessage::Opened(reply))
            .await;
    }
}

#[tokio::test]
async fn only_a_negotiated_bodyless_read_can_request_a_standard_offer() {
    use crate::actor::HttpOpening;
    for (negotiated, opening, expected) in [
        (false, HttpOpening::BodylessRead, false),
        (true, HttpOpening::Ordinary, false),
        (true, HttpOpening::Proxy, false),
        (true, HttpOpening::FixedPost(65536), false),
        (true, HttpOpening::BodylessRead, true),
    ] {
        let mut fixture = HttpFixture::new(1).await;
        fixture
            .actor
            .session_mut(&fixture.key)
            .unwrap()
            .http_openings = Reservations::negotiated(negotiated);
        let HttpAdmission::Admitted(registration) =
            fixture.start_http_request(1, opening).await.unwrap()
        else {
            panic!("expected ordinary HTTP admission");
        };
        fixture.registrations.push(*registration);
        let ControlMessage::Open(open) = fixture.recv_control().await else {
            panic!("expected OPEN");
        };
        assert_eq!(
            open.metadata
                .get(http_open::BODYLESS_READ_KEY)
                .map(String::as_str),
            expected.then_some(http_open::BODYLESS_READ)
        );
        assert!(!open.metadata.contains_key(http_open::RESERVATION));
        assert!(!open.metadata.contains_key(http_open::POST_BYTES_KEY));
        assert!(!fixture.stream(open.stream_id).authorization_in_flight);
    }
}

#[tokio::test]
async fn http_last_write_waits_for_authorization_then_uses_one_actor_turn() {
    use tunnel_http_bridge::{OutboundEnd, channel, pump_outbound};

    let (mut fixture, open, authorization) = HttpFixture::reserved_read().await;
    let handle = Arc::new(fixture.command_handle().await);
    let registration = fixture.registrations.pop().unwrap();
    let (writer, _reader, signal, _pause) =
        crate::http::forward::actor_carriers(&handle, registration);
    assert_eq!(Arc::strong_count(&handle), 3, "both pumps share the handle");
    let (bridge, rx, _) = channel(tunnel_http_bridge::HANDOFF_CAPACITY);
    let request = request_bytes();
    bridge.send_data(request.clone().into()).await.unwrap();
    bridge.finish().unwrap();
    drop(bridge);
    let mut pump = Box::pin(pump_outbound(rx, writer));
    assert!(futures_util::poll!(&mut pump).is_pending());
    let write = fixture.actor.rx.try_recv().unwrap();
    assert!(matches!(write, Command::WriteEchoStream { .. }));
    fixture.actor.handle(write).await;
    assert!(futures_util::poll!(&mut pump).is_pending());
    assert!(fixture.drain_data().is_empty());
    assert!(fixture.actor.rx.is_empty());

    fixture.actor.handle(authorization).await;
    assert!(matches!(
        fixture.recv_control().await,
        ControlMessage::AuthorizationConfirmed(_)
    ));
    assert_eq!(
        futures_util::poll!(&mut pump),
        std::task::Poll::Ready(OutboundEnd::Finished)
    );
    assert!(fixture.actor.rx.is_empty(), "no separate FIN command");
    let frames = fixture.drain_data();
    assert_eq!(frames.len(), 2);
    assert_eq!((frames[0].kind, frames[0].sequence), (FrameKind::Data, 1));
    assert_eq!(frames[0].payload, request);
    assert_eq!((frames[1].kind, frames[1].sequence), (FrameKind::Fin, 2));
    assert!(fixture.stream(2).admission.open_pending());
    fixture.acknowledge_read(&open).await;
    assert!(fixture.drain_data().is_empty());
    signal.abort();
}

#[tokio::test]
async fn fresh_read_before_or_after_opened_sequences_exactly_once() {
    for opened_first in [false, true] {
        let (mut fixture, open, read) = HttpFixture::reserved_read().await;
        let (tx, mut rx) = oneshot::channel();
        fixture.actor.write_echo_stream(
            fixture.key.clone(),
            2,
            open.operation_id.clone(),
            request_bytes(),
            tx,
        );
        if opened_first {
            fixture.acknowledge_read(&open).await;
        }
        assert!(rx.try_recv().is_err());
        assert!(fixture.drain_data().is_empty());
        assert!(fixture.drain_control().is_empty());
        fixture.actor.handle(read).await;
        let ControlMessage::AuthorizationConfirmed(confirmed) = fixture.recv_control().await else {
            panic!("expected confirmation");
        };
        let owner = &fixture.actor.session_for(&fixture.key).unwrap().owner;
        assert_eq!(
            confirmed.nonce,
            http_open::nonce(&open, &wire::owner_id(owner), GENERATION)
        );
        assert_eq!(confirmed.reply_to, "prior");
        assert_eq!(confirmed.challenge_id, open.message_id);
        assert!(rx.try_recv().unwrap().is_ok());
        assert_eq!(fixture.stream(2).admission.open_pending(), !opened_first);
        assert_eq!(
            fixture.actor.http_maintenance.openings,
            [1, 1, u64::from(!opened_first)]
        );
        assert!(
            fixture
                .actor
                .finish_http_stream(&fixture.key, 2, &open.operation_id)
        );
        let sent = fixture.drain_data();
        assert_eq!(sent.len(), 2);
        assert_eq!(
            (sent[0].kind, sent[1].kind),
            (FrameKind::Data, FrameKind::Fin)
        );
        fixture.acknowledge_read(&open).await;
        fixture.acknowledge_read(&open).await;
        assert!(!fixture.stream(2).admission.open_pending());
        assert!(fixture.drain_data().is_empty());
        assert!(fixture.drain_control().is_empty());
    }
}

#[tokio::test]
async fn recovery_keeps_acknowledged_reads_and_forgets_only_exact_refusals_after_early_data() {
    use crate::actor::stream_identity_tests::enable_active_rotation;
    for rejected in [true, false] {
        let (mut fixture, open, read) = HttpFixture::reserved_read().await;
        enable_active_rotation(&mut fixture.actor, &fixture.key);
        fixture.actor.handle(read).await;
        assert!(matches!(
            fixture.recv_control().await,
            ControlMessage::AuthorizationConfirmed(_)
        ));
        // Exercise the production GET order before the exit's OPENED can
        // arrive. All three frames can be in the lost writer or on the wire.
        let request = request_bytes();
        let (head, end) = request.split_at(request.len() - END_RECORD.len());
        for record in [head, end] {
            let (tx, mut rx) = oneshot::channel();
            fixture.actor.write_echo_stream(
                fixture.key.clone(),
                open.stream_id,
                open.operation_id.clone(),
                record.to_vec(),
                tx,
            );
            assert!(rx.try_recv().unwrap().is_ok());
        }
        assert!(
            fixture
                .actor
                .finish_http_stream(&fixture.key, 2, &open.operation_id)
        );
        assert_eq!(fixture.drain_data().len(), 3);
        assert!(fixture.stream(2).admission.open_pending());
        fixture.actor.disconnect_data(fixture.carrier.clone()).await;
        assert!(fixture.drain_control().is_empty());
        let mut wrong = open.clone();
        wrong.message_id.push('x');
        fixture.acknowledge_read(&wrong).await;
        assert!(fixture.drain_control().is_empty());
        assert_eq!(
            fixture
                .stream(2)
                .sequence
                .direction(Direction::RelayToConnector)
                .replay_len(),
            3
        );
        if rejected {
            let refusal = Rejected::new(
                "expired",
                open.message_id,
                open.session_id,
                EPOCH,
                open.stream_id,
                open.operation_id.clone(),
                tunnel_protocol::open_refusal::AUTHORIZATION_WINDOW_EXPIRED.code(),
                tunnel_protocol::open_refusal::AUTHORIZATION_WINDOW_EXPIRED.reason(),
            );
            fixture
                .actor
                .inbound_control(fixture.key.clone(), ControlMessage::Rejected(refusal))
                .await;
            assert_eq!(
                fixture.actor.http_maintenance.open_refusals,
                [1, 0, 0, 0, 0]
            );
            let ControlMessage::StreamForget(forget) = fixture.recv_control().await else {
                panic!("the exact refusal must precede the roster");
            };
            assert_eq!(forget.operation_id, open.operation_id);
            assert_eq!(forget.stream_id, 2);
            assert!(fixture.registration(2).base.open_refusal.get().is_some());
        } else {
            fixture.acknowledge_read(&open).await;
            assert_eq!(
                fixture
                    .stream(2)
                    .sequence
                    .direction(Direction::RelayToConnector)
                    .replay_len(),
                3
            );
        }
        let ControlMessage::RecoveryBegin(begin) = fixture.recv_control().await else {
            panic!("missing recovery roster");
        };
        assert_eq!(
            begin.roster.stream_ids,
            if rejected { vec![1] } else { vec![1, 2] }
        );
        assert!(matches!(
            fixture.recv_control().await,
            ControlMessage::RecoveryClosed(_)
        ));
        assert!(fixture.drain_control().is_empty());
        assert!(fixture.drain_data().is_empty());
        if rejected {
            assert_eq!(fixture.session_budget().0, 0);
        }
    }
}

#[tokio::test]
async fn a_cancelled_reserved_read_never_confirms_a_late_result() {
    let (mut fixture, open, read) = HttpFixture::reserved_read().await;
    fixture
        .actor
        .remove_echo_stream(&fixture.registrations[1].base, None);
    assert!(fixture.stream(2).admission.registration_dropped());
    fixture.actor.handle(read).await;
    let ControlMessage::AuthorizationInvalidated(message) = fixture.recv_control().await else {
        panic!("cancelled reads cannot release held bytes");
    };
    assert_eq!(message.reason, TERMINAL_STREAM_CHALLENGE_REASON);
    assert!(!fixture.stream(2).authorization_in_flight);
    assert!(fixture.stream(2).authorized_until.is_none());
    assert!(fixture.drain_data().is_empty());
    fixture.acknowledge_read(&open).await;
    let frames = fixture.drain_data();
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].kind, FrameKind::Reset);
}

#[tokio::test]
async fn a_reserved_read_rechecks_the_exact_fence_and_principal() {
    for change in ["owner", "principal", "constraints", "credential", "stale"] {
        let (mut fixture, open, mut read) = HttpFixture::reserved_read().await;
        let Command::ChallengeAuthorized {
            result, challenge, ..
        } = &mut read
        else {
            unreachable!()
        };
        let (Some(grant), Some(owner), Some(identity), _) = result.as_mut().as_mut().unwrap()
        else {
            panic!("fixture must have an active owner and identity");
        };
        match change {
            "owner" => owner.token.boot_id.push('x'),
            "principal" => grant.principal_id = Uuid::nil(),
            "constraints" => grant.constraints = serde_json::json!({"changed":true}),
            "credential" => identity.credential_active = false,
            "stale" => challenge.received_at -= StdDuration::from_secs(10),
            _ => unreachable!(),
        }
        let (tx, mut rx) = oneshot::channel();
        fixture.actor.write_echo_stream(
            fixture.key.clone(),
            2,
            open.operation_id.clone(),
            request_bytes(),
            tx,
        );
        fixture.actor.handle(read).await;
        assert!(
            matches!(
                fixture.recv_control().await,
                ControlMessage::AuthorizationInvalidated(_)
            ),
            "{change}"
        );
        assert!(rx.try_recv().unwrap().is_err());
        assert!(fixture.stream(2).authorized_until.is_none());
        assert!(fixture.drain_data().is_empty());
        assert_eq!(fixture.actor.http_maintenance.openings, [1, 1, 0]);
    }
}

/// An exit that has been quiet, with a fresh offer of its own at the owner.
/// The caller loses the grant after that offer was made and before its use.
#[tokio::test]
async fn a_grant_removed_between_a_renewed_offer_and_its_use_runs_nothing() {
    for change in ["grant", "principal", "credential", "owner", "none"] {
        let mut fixture = HttpFixture::new(1).await;
        fixture
            .actor
            .session_mut(&fixture.key)
            .unwrap()
            .http_openings = Reservations::negotiated(true).with_renewal(true);
        assert!(
            fixture
                .actor
                .http_maintenance
                .warm_exits
                .ask(&fixture.key, std::time::Instant::now())
        );
        // The first stream of the fixture is the last one the exit has seen.
        fixture
            .actor
            .inbound_control(fixture.key.clone(), fixture.renewed_offer("quiet", 1))
            .await;
        let HttpAdmission::Admitted(registration) = fixture
            .start_http_request(1, crate::actor::HttpOpening::BodylessRead)
            .await
            .unwrap()
        else {
            panic!("the stream must be admitted locally");
        };
        fixture.registrations.push(*registration);
        let ControlMessage::Open(open) = fixture.recv_control().await else {
            panic!("expected OPEN");
        };
        assert_eq!(open.metadata[http_open::RESERVATION], "quiet");
        let mut read = tokio::time::timeout(StdDuration::from_secs(2), fixture.actor.rx.recv())
            .await
            .unwrap()
            .unwrap();
        let Command::ChallengeAuthorized { result, .. } = &mut read else {
            panic!("every use of an offer reads the catalog");
        };
        let (grant, owner, identity, _) = result.as_mut().as_mut().unwrap();
        match change {
            "grant" => *grant = None,
            "principal" => grant.as_mut().unwrap().principal_id = Uuid::nil(),
            "credential" => identity.as_mut().unwrap().credential_active = false,
            "owner" => owner.as_mut().unwrap().token.boot_id.push('x'),
            _ => {}
        }
        let (tx, mut rx) = oneshot::channel();
        fixture.actor.write_echo_stream(
            fixture.key.clone(),
            open.stream_id,
            open.operation_id.clone(),
            request_bytes(),
            tx,
        );
        fixture.actor.handle(read).await;
        let answer = fixture.recv_control().await;
        if change == "none" {
            assert!(matches!(answer, ControlMessage::AuthorizationConfirmed(_)));
            assert_eq!(fixture.drain_data().len(), 1);
            continue;
        }
        assert!(
            matches!(answer, ControlMessage::AuthorizationInvalidated(_)),
            "{change}"
        );
        assert!(rx.try_recv().unwrap().is_err(), "{change}");
        assert!(fixture.stream(open.stream_id).authorized_until.is_none());
        assert!(fixture.drain_data().is_empty(), "{change}");
    }
}

#[tokio::test]
async fn an_offer_that_was_not_asked_for_is_never_used() {
    for (selected, asked, stream_id, closes) in [
        (true, true, 1, false),
        (true, false, 1, false),
        (false, true, 1, true),
        (true, true, 1_000, true),
    ] {
        let mut fixture = HttpFixture::new(1).await;
        fixture
            .actor
            .session_mut(&fixture.key)
            .unwrap()
            .http_openings = Reservations::negotiated(true).with_renewal(selected);
        if asked {
            fixture
                .actor
                .http_maintenance
                .warm_exits
                .ask(&fixture.key, std::time::Instant::now());
        }
        let offer = fixture.renewed_offer("own", stream_id);
        fixture
            .actor
            .inbound_control(fixture.key.clone(), offer)
            .await;
        assert_eq!(
            fixture.actor.session_for(&fixture.key).is_none(),
            closes,
            "{selected} {asked} {stream_id}"
        );
        if closes {
            continue;
        }
        let HttpAdmission::Admitted(registration) = fixture
            .start_http_request(1, crate::actor::HttpOpening::BodylessRead)
            .await
            .unwrap()
        else {
            panic!("expected ordinary HTTP admission");
        };
        fixture.registrations.push(*registration);
        let ControlMessage::Open(open) = fixture.recv_control().await else {
            panic!("expected OPEN");
        };
        assert_eq!(open.metadata.contains_key(http_open::RESERVATION), asked);
    }
}

#[tokio::test]
async fn a_wall_clock_step_back_does_not_refuse_a_reserved_read() {
    let (mut fixture, _open, read) = HttpFixture::reserved_read().await;
    let Command::ChallengeAuthorized { key, challenge, .. } = read else {
        unreachable!()
    };
    let stream = fixture.stream(2);
    let (consumer, service_id) = (stream.consumer.clone(), stream.service_id);
    let session = fixture.actor.session_for(&key).unwrap();
    let spki = session.identity.spki_fingerprint.clone();
    // The actor read the clock just before it stepped back.
    let before = Utc::now() + chrono::Duration::seconds(1);
    fixture
        .actor
        .spawn_challenge_read(key, *challenge, consumer, service_id, before, spki);
    let command = tokio::time::timeout(StdDuration::from_secs(2), fixture.actor.rx.recv())
        .await
        .unwrap()
        .unwrap();
    let Command::ChallengeAuthorized { result, .. } = command else {
        panic!("expected the catalog result");
    };
    assert!(result.is_ok(), "{:?}", result.as_ref().as_ref().err());
}

#[tokio::test]
async fn reserved_data_is_bounded_then_resumes_only_on_matching_opened() {
    for bytes in [1, http_open::EARLY_BYTES] {
        let (mut fixture, open, read) = HttpFixture::reserved_read().await;
        fixture.actor.handle(read).await;
        assert!(matches!(
            fixture.recv_control().await,
            ControlMessage::AuthorizationConfirmed(_)
        ));
        let limit = (http_open::EARLY_BYTES / bytes).min(http_open::EARLY_FRAMES - 2);
        for _ in 0..limit {
            let (tx, mut rx) = oneshot::channel();
            fixture.actor.write_echo_stream(
                fixture.key.clone(),
                2,
                open.operation_id.clone(),
                vec![0; bytes],
                tx,
            );
            assert!(rx.try_recv().unwrap().is_ok());
        }
        let (tx, mut rx) = oneshot::channel();
        fixture.actor.write_echo_stream(
            fixture.key.clone(),
            2,
            open.operation_id.clone(),
            vec![0],
            tx,
        );
        assert_eq!(fixture.drain_data().len(), limit);
        assert!(rx.try_recv().is_err());
        let mut wrong = open.clone();
        wrong.message_id.push('x');
        fixture.acknowledge_read(&wrong).await;
        assert!(fixture.drain_data().is_empty());
        assert!(rx.try_recv().is_err());
        fixture.acknowledge_read(&open).await;
        assert_eq!(fixture.drain_data().len(), 1);
        assert!(rx.try_recv().unwrap().is_ok());
        assert_eq!(fixture.actor.http_maintenance.openings, [1, 1, 1]);
    }
}

#[tokio::test]
async fn reserved_rejection_releases_replay_without_reissuing_the_operation() {
    for confirmed in [false, true] {
        let (mut fixture, open, read) = HttpFixture::reserved_read().await;
        fixture.enable_reclaim();
        let mut read = Some(read);
        if confirmed {
            fixture.actor.handle(read.take().unwrap()).await;
            assert!(matches!(
                fixture.recv_control().await,
                ControlMessage::AuthorizationConfirmed(_)
            ));
            fixture.write_request(2).await;
            assert_eq!(fixture.drain_data().len(), 1);
        }
        let refusal = tunnel_protocol::open_refusal::OPEN_ADMISSION_FULL;
        let rejected = Rejected::new(
            "rejected",
            open.message_id,
            open.session_id,
            EPOCH,
            2,
            open.operation_id,
            refusal.code(),
            refusal.reason(),
        );
        fixture
            .actor
            .inbound_control(fixture.key.clone(), ControlMessage::Rejected(rejected))
            .await;
        assert_eq!(
            fixture.actor.http_maintenance.open_refusals,
            [0, 0, 1, 0, 0]
        );
        if let Some(read) = read {
            fixture.actor.handle(read).await;
        }
        assert!(fixture.registration(2).base.closed.is_cancelled());
        assert!(fixture.registration(2).base.open_refusal.get().is_some());
        assert!(matches!(
            fixture.recv_control().await,
            ControlMessage::StreamForget(_)
        ));
        assert!(fixture.drain_control().is_empty());
        assert!(fixture.drain_data().is_empty());
        assert_eq!(fixture.session_budget().0, 0);
        let session = fixture.actor.session_mut(&fixture.key).unwrap();
        assert_eq!(session.http_reclaim.release(&[2]), 0, "no admitted stream");
    }
}

/// The exit resets early DATA on one socket and refuses the OPEN on the
/// other. The refusal must still name the outcome when the reset wins, even
/// after the failed write has closed the consumer side.
/// Only a request that left ahead of its OPENED has a refusal to wait for,
/// and only until the OPENED, a refusal or the end of the session.
#[tokio::test]
async fn wait02_an_early_request_is_undecided_until_its_opened() {
    let refusal = |fixture: &HttpFixture| fixture.registration(2).base.open_refusal_handle();
    let (mut fixture, open, read) = HttpFixture::reserved_read().await;
    let opened = refusal(&fixture);
    assert!(opened.is_undecided());
    fixture.actor.handle(read).await;
    fixture.acknowledge_read(&open).await;
    assert!(!opened.is_undecided());

    let (mut fixture, open, _read) = HttpFixture::reserved_read().await;
    let refused = refusal(&fixture);
    let rejected = ControlMessage::Rejected(stream_limit(&open));
    let key = fixture.key.clone();
    fixture.actor.inbound_control(key, rejected).await;
    assert!(!refused.is_undecided());

    let (fixture, _open, _read) = HttpFixture::reserved_read().await;
    let lost = refusal(&fixture);
    drop(fixture);
    assert!(!lost.is_undecided());

    // Without an offer nothing goes ahead.
    let mut fixture = HttpFixture::new(1).await;
    let opening = crate::actor::HttpOpening::BodylessRead;
    let HttpAdmission::Admitted(registration) =
        fixture.start_http_request(1, opening).await.unwrap()
    else {
        panic!("expected ordinary HTTP admission");
    };
    assert!(!registration.base.open_refusal_handle().is_undecided());
}

#[tokio::test]
async fn a_reset_that_beats_its_refusal_still_reports_not_dispatched() {
    let (mut fixture, open, read) = HttpFixture::reserved_read().await;
    fixture.actor.handle(read).await;
    let _ = fixture.recv_control().await;
    fixture.write_request(2).await;
    assert_eq!(fixture.drain_data().len(), 1);
    let refusal = fixture.registration(2).base.open_refusal_handle();
    fixture
        .inbound(tunnel_protocol::Frame::reset(
            EPOCH,
            GENERATION,
            2,
            1,
            0,
            tunnel_protocol::reset_reason::PROTOCOL,
        ))
        .await;
    assert!(fixture.stream(2).terminal);
    assert!(fixture.stream(2).admission.open_pending());
    assert!(refusal.get().is_none());
    assert!(fixture.actor.close_echo_stream_with_cause(
        &fixture.key.clone(),
        2,
        &open.operation_id,
        None
    ));
    let (code, ()) = tokio::join!(refusal.wait(), async {
        tokio::task::yield_now().await;
        fixture
            .actor
            .inbound_control(
                fixture.key.clone(),
                ControlMessage::Rejected(stream_limit(&open)),
            )
            .await;
    });
    assert_eq!(code, Some("RESOURCE_EXHAUSTED"));
    // Without a refusal the wait is bounded and invents nothing.
    let silent = crate::actor::StreamOpenRefusal::default();
    let _undecided = crate::actor::UndecidedOpen::new(&silent);
    assert_eq!(silent.wait().await, None);
}

/// Only the exit's own words for a late offer, about a stream that was opened
/// on one, allow another try.
#[test]
fn wait05_only_the_exact_refusal_of_a_late_offer_is_one() {
    use crate::actor::{OFFER_EXPIRED_CODE, stream_open_refusal_code};
    let late = tunnel_protocol::open_refusal::AUTHORIZATION_WINDOW_EXPIRED;
    let code = |code: &str, reason: &str, on_offer| {
        let rejected = Rejected::new("r", "o", "s", EPOCH, 2, "op", code, reason);
        stream_open_refusal_code(&rejected, on_offer, false)
    };
    assert_eq!(code(late.code(), late.reason(), true), OFFER_EXPIRED_CODE);
    for (code, expected) in [
        (code(late.code(), late.reason(), false), "DEVICE_REJECTED"),
        (code(late.code(), "another reason", true), "DEVICE_REJECTED"),
        (
            code("STALE_REQUEST", late.reason(), true),
            "DEVICE_REJECTED",
        ),
        (code("RESOURCE_EXHAUSTED", "", true), "RESOURCE_EXHAUSTED"),
    ] {
        assert_eq!(code, expected);
    }
}

fn stream_limit(open: &Open) -> Rejected {
    let refusal = tunnel_protocol::open_refusal::STREAM_LIMIT;
    Rejected::new(
        "full",
        &open.message_id,
        &open.session_id,
        EPOCH,
        open.stream_id,
        &open.operation_id,
        refusal.code(),
        refusal.reason(),
    )
}

#[tokio::test]
async fn http_open_refusal_counts_only_the_first_exact_pending_match() {
    let (mut fixture, open, _read) = HttpFixture::reserved_read().await;
    let refusal = stream_limit(&open);
    for wrong in [
        Rejected {
            session_id: "different".to_owned(),
            ..refusal.clone()
        },
        Rejected {
            epoch: EPOCH + 1,
            ..refusal.clone()
        },
        Rejected {
            stream_id: open.stream_id + 1,
            ..refusal.clone()
        },
        Rejected {
            operation_id: "different".to_owned(),
            ..refusal.clone()
        },
        Rejected {
            reply_to: "different".to_owned(),
            ..refusal.clone()
        },
    ] {
        fixture
            .actor
            .inbound_control(fixture.key.clone(), ControlMessage::Rejected(wrong))
            .await;
    }
    assert_eq!(fixture.actor.http_maintenance.open_refusals, [0; 5]);
    // Keep the matching tombstone through a freeze to exercise duplicates
    // even when the stream can still be found by its ID.
    fixture.actor.enter_rotation_freeze_for_test(&fixture.key);
    for _ in 0..2 {
        fixture
            .actor
            .inbound_control(
                fixture.key.clone(),
                ControlMessage::Rejected(refusal.clone()),
            )
            .await;
        assert_eq!(
            fixture.actor.http_maintenance.open_refusals,
            [0, 1, 0, 0, 0]
        );
    }
}

#[tokio::test]
async fn late_and_non_http_refusals_do_not_increment_http_counters() {
    let (mut fixture, open, _read) = HttpFixture::reserved_read().await;
    fixture.acknowledge_read(&open).await;
    fixture
        .actor
        .inbound_control(
            fixture.key.clone(),
            ControlMessage::Rejected(stream_limit(&open)),
        )
        .await;
    assert_eq!(fixture.actor.http_maintenance.open_refusals, [0; 5]);

    for raw in [
        None,
        Some(crate::actor::HttpStreamState::new(false, 4096, FS_STREAM_OPERATION).0),
    ] {
        let (mut fixture, open, _read) = HttpFixture::reserved_read().await;
        let session = fixture.actor.session_mut(&fixture.key).unwrap();
        session.streams.get_mut(&open.stream_id).unwrap().http = raw;
        fixture
            .actor
            .inbound_control(
                fixture.key.clone(),
                ControlMessage::Rejected(stream_limit(&open)),
            )
            .await;
        assert_eq!(fixture.actor.http_maintenance.open_refusals, [0; 5]);
    }
}

#[tokio::test]
async fn full_remote_journal_waits_before_open_until_an_exact_slot_is_reclaimed() {
    use crate::actor::HttpOpening;
    let mut fixture = HttpFixture::new(1).await;
    fixture.enable_reclaim();
    let cap = http_open::MAX_RECLAIM_PENDING as u64;
    let session = fixture.actor.session_mut(&fixture.key).unwrap();
    // One live stream and 511 older FORGETs still waiting at the exit.
    for id in 2..=cap {
        session.http_reclaim.retire(id);
    }
    session.next_stream_id = cap + 1;
    let Ok(HttpAdmission::Wait(wait)) = fixture.start_http_request(1, HttpOpening::Proxy).await
    else {
        panic!("remote journal must pace admission")
    };
    let mut ready = std::pin::pin!(wait.capacity_available());
    let ignored = fixture.reclaimed(&[1, cap + 1]);
    fixture
        .actor
        .inbound_control(fixture.key.clone(), ignored)
        .await;
    assert!(futures_util::poll!(&mut ready).is_pending());
    // FORGET transfers the slot. The early notice for 1 released nothing.
    fixture.reset_and_forget(1, 1).await;
    assert!(futures_util::poll!(&mut ready).is_pending());
    assert!(fixture.control_rx.is_empty());
    let session = fixture.actor.session_mut(&fixture.key).unwrap();
    assert!(session.streams.is_empty());
    assert_eq!(session.next_stream_id, cap + 1);
    assert!(session.http_reclaim.full(0));
    // An old control task cannot affect this session, even with the same IDs.
    let mut stale = fixture.key.clone();
    std::sync::Arc::make_mut(&mut stale).epoch += 1;
    let receipt = fixture.reclaimed(&[1]);
    fixture.actor.inbound_control(stale, receipt.clone()).await;
    assert!(futures_util::poll!(&mut ready).is_pending());
    fixture
        .actor
        .inbound_control(fixture.key.clone(), receipt.clone())
        .await;
    assert!(futures_util::poll!(&mut ready).is_ready());
    let Ok(HttpAdmission::Admitted(next)) = fixture.start_http_request(2, HttpOpening::Proxy).await
    else {
        panic!("exactly one slot must be available")
    };
    assert_eq!(next.base.stream_id, cap + 1);
    assert!(matches!(
        fixture.recv_control().await,
        ControlMessage::Open(_)
    ));
    fixture
        .actor
        .inbound_control(fixture.key.clone(), receipt)
        .await;
    assert!(matches!(
        fixture.start_http_request(3, HttpOpening::Proxy).await,
        Ok(HttpAdmission::Wait(_))
    ));
    assert!(fixture.control_rx.is_empty());
    assert_eq!(fixture.actor.http_maintenance.reclamation, [1, 1, 2]);
}

#[tokio::test]
async fn unsolicited_or_mismatched_reclaim_advisories_close_the_control_session() {
    for (negotiated, wrong_session) in [(false, false), (true, false), (true, true)] {
        let mut fixture = HttpFixture::new(1).await;
        if negotiated {
            fixture.enable_reclaim();
        }
        let mut message = fixture.reclaimed(&[1]);
        if let ControlMessage::StreamReclaimed(report) = &mut message {
            if wrong_session {
                report.session_id.push_str("-stale");
            } else if negotiated {
                report.epoch += 1;
            }
        }
        fixture
            .actor
            .inbound_control(fixture.key.clone(), message)
            .await;
        assert!(fixture.actor.session_for(&fixture.key).is_none());
    }
}

#[tokio::test]
async fn busy_proxy_waits_for_retirement_before_allocating_a_new_stream_id() {
    use crate::actor::HttpOpening;
    for (large, opening, should_wait) in [
        (true, HttpOpening::BodylessRead, true),
        (true, HttpOpening::FixedPost(512), true),
        (true, HttpOpening::Ordinary, false),
        (false, HttpOpening::BodylessRead, false),
    ] {
        // Scale down the slot limit to force the same capacity edge on
        // every run. No clock races or new OPEN are needed for the wait.
        let mut fixture = HttpFixture::new(1).await;
        fixture.actor.options.limits.max_streams_per_device = 1;
        fixture
            .actor
            .session_mut(&fixture.key)
            .unwrap()
            .http_openings = Reservations::negotiated_profile(true, large);
        let result = fixture.start_http_request(1, opening).await;
        assert!(fixture.control_rx.is_empty());
        if !should_wait {
            assert!(matches!(result, Err(crate::actor::RelayError::StreamLimit)));
            continue;
        }
        let Ok(HttpAdmission::Wait(wait)) = result else {
            panic!("expected bounded wait")
        };
        let mut ready = std::pin::pin!(wait.capacity_available());
        assert!(futures_util::poll!(&mut ready).is_pending());
        fixture.reset_and_forget(1, 1).await;
        assert!(futures_util::poll!(&mut ready).is_ready());
        assert!(
            fixture
                .actor
                .session_mut(&fixture.key)
                .unwrap()
                .http_retirement
                .is_none()
        );
        let Ok(HttpAdmission::Admitted(next)) = fixture.start_http_request(2, opening).await else {
            panic!("retirement releases a slot");
        };
        assert_eq!(next.base.stream_id, 2);
        assert!(matches!(
            fixture.recv_control().await,
            ControlMessage::Open(_)
        ));
        assert!(fixture.control_rx.is_empty());
    }
}

/// The calls of all relays meet at the exit's owner. One caller that holds its
/// share there waits, and another one is admitted.
#[tokio::test]
async fn a_caller_with_its_share_of_an_exit_waits_and_another_does_not() {
    use crate::actor::HttpOpening;
    // 57 places more than 19 free ones allow, of 76.
    for (others, share, admitted) in [(0, None, false), (1, None, true), (0, Some(false), true)] {
        let mut fixture =
            HttpFixture::with_extended_window(tunnel_protocol::HttpWindow::MiB1).await;
        let limits = &mut fixture.actor.options.limits;
        limits.max_streams_per_device = 76;
        limits.http_open_profile = crate::HttpOpenProfile::Small256;
        limits.share_exit_between_callers = share;
        for index in 0..57 {
            let registration = fixture.admit_http(index).await;
            fixture.registrations.push(registration);
        }
        let session = fixture.actor.session_mut(&fixture.key).unwrap();
        session.http_openings = Reservations::negotiated_profile(true, true);
        for stream in session.streams.values_mut().take(others) {
            stream.consumer.principal_id = uuid::Uuid::new_v4();
        }
        let result = fixture
            .start_http_request(58, HttpOpening::BodylessRead)
            .await;
        match result {
            Ok(HttpAdmission::Admitted(_)) => assert!(admitted, "{others} {share:?}"),
            Ok(HttpAdmission::Wait(_)) => assert!(!admitted, "{others} {share:?}"),
            Err(error) => panic!("{error:?}"),
        }
    }
}

#[tokio::test]
async fn closing_a_busy_session_releases_waiters_without_sending_an_open() {
    let mut fixture = HttpFixture::new(1).await;
    fixture.actor.options.limits.max_streams_per_device = 1;
    fixture
        .actor
        .session_mut(&fixture.key)
        .unwrap()
        .http_openings = Reservations::negotiated_profile(true, true);
    let Ok(HttpAdmission::Wait(wait)) = fixture
        .start_http_request(1, crate::actor::HttpOpening::Proxy)
        .await
    else {
        panic!("expected bounded wait")
    };
    let mut ready = std::pin::pin!(wait.capacity_available());
    assert!(futures_util::poll!(&mut ready).is_pending());
    let _ = fixture.actor.remove_session(&fixture.key.scope()).unwrap();
    assert!(futures_util::poll!(&mut ready).is_ready());
    assert!(fixture.control_rx.is_empty());
}

/// Task row M6-C821: the caller must learn that its request never left the
/// relay, however the stream ended. Once a byte was sequenced the relay has
/// no such proof.
#[tokio::test]
async fn only_an_unsent_request_is_proven_not_dispatched() {
    for ending in ["catalog", "refused", "reset", "closed", "session"] {
        for sent in [false, true] {
            // The first grant check decides these before any DATA can go.
            if sent && matches!(ending, "catalog" | "refused") {
                continue;
            }
            let (mut fixture, open, mut read) = HttpFixture::reserved_read().await;
            let status = fixture.registration(2).result_status.clone();
            let Command::ChallengeAuthorized { result, .. } = &mut read else {
                unreachable!()
            };
            match ending {
                "catalog" => **result = Err("test".to_owned()),
                "refused" => result.as_mut().as_mut().unwrap().0 = None,
                _ => {}
            }
            let mut read = Some(read);
            if sent {
                fixture.actor.handle(read.take().unwrap()).await;
                assert!(matches!(
                    fixture.recv_control().await,
                    ControlMessage::AuthorizationConfirmed(_)
                ));
                fixture.write_request(2).await;
                assert_eq!(fixture.drain_data().len(), 1);
            }
            assert!(status.borrow().is_none());
            let key = fixture.key.clone();
            match ending {
                "catalog" | "refused" => fixture.actor.handle(read.take().unwrap()).await,
                "reset" => {
                    fixture.actor.reset_http_stream(
                        &key,
                        2,
                        &open.operation_id,
                        tunnel_protocol::reset_reason::ADAPTER_FAILURE,
                    );
                }
                "closed" => {
                    fixture.actor.close_echo_stream(&key, 2, &open.operation_id);
                }
                "session" => fixture.actor.close_session(&key, "test").await,
                _ => unreachable!(),
            }
            let execution = status.borrow().as_ref().map(|s| s.execution.clone());
            assert_eq!(
                execution.as_deref(),
                (!sent).then_some("not_dispatched"),
                "{ending}, sent={sent}"
            );
        }
    }
}

fn body_zstd_marker(open: &Open) -> Option<&str> {
    open.metadata
        .get(tunnel_protocol::HTTP_BODY_ZSTD_KEY)
        .map(String::as_str)
}

impl HttpFixture {
    fn select_body_zstd(&mut self, session: bool, allow: bool) {
        self.actor.session_mut(&self.key).unwrap().http_body_zstd = session;
        self.allow_body_zstd = allow;
    }

    fn body_zstd_streams(&self) -> [u64; 5] {
        self.actor
            .http_forward_diagnostics
            .body_zstd()
            .totals()
            .streams
    }
}

/// The marker needs both the session and the caller, on a local and on a
/// forwarded request alike.
#[tokio::test]
async fn an_open_names_body_zstd_only_when_the_session_and_the_service_allow_it() {
    use crate::actor::HttpOpening;
    let mut fixture = HttpFixture::new(1).await;
    // The fixture's own first stream is not allowed.
    assert_eq!(fixture.body_zstd_streams(), [0, 1, 0, 0, 0]);
    let mut index = 1;
    for opening in [HttpOpening::Proxy, HttpOpening::Ordinary] {
        for (session, allow) in [(true, true), (true, false), (false, true), (false, false)] {
            fixture.select_body_zstd(session, allow);
            let before = fixture.body_zstd_streams();
            let Ok(HttpAdmission::Admitted(registration)) =
                fixture.start_http_request(index, opening).await
            else {
                panic!("the stream has room");
            };
            let ControlMessage::Open(open) = fixture.recv_control().await else {
                panic!("expected OPEN");
            };
            let on = session && allow;
            assert_eq!(body_zstd_marker(&open), on.then_some("v1"));
            assert_eq!(registration.body_zstd, on);
            let after = fixture.body_zstd_streams();
            let counted = [0, 1, 2, 3].map(|at| after[at] - before[at]);
            assert_eq!(
                counted,
                [
                    u64::from(on),
                    u64::from(!allow),
                    u64::from(allow && !session),
                    0
                ]
            );
            fixture.registrations.push(*registration);
            index += 1;
        }
    }
}

/// Compressing for an exit in the same data centre costs more time than it
/// saves. An exit nobody has measured yet is not one of those.
#[tokio::test]
async fn an_open_to_a_near_exit_does_not_name_body_zstd() {
    let mut fixture = HttpFixture::new(1).await;
    fixture.select_body_zstd(true, true);
    let limit = crate::config::DEFAULT_HTTP_BODY_ZSTD_MIN_RTT;
    let none = std::time::Duration::ZERO;
    for (index, sample, min_rtt, on) in [
        (1, None, limit, true),
        (2, Some(limit), limit, true),
        (3, Some(limit / 2), limit, false),
        // A busy exit answers late. It is no farther away.
        (4, Some(limit * 50), limit, false),
        // The operator compresses at any distance.
        (5, None, none, true),
    ] {
        fixture.actor.options.limits.http_body_zstd_min_rtt = min_rtt;
        if let Some(sample) = sample {
            let session = fixture.actor.session_mut(&fixture.key).unwrap();
            session.round_trip.observe(sample);
        }
        let before = fixture.body_zstd_streams();
        let Ok(HttpAdmission::Admitted(registration)) = fixture
            .start_http_request(index, crate::actor::HttpOpening::Proxy)
            .await
        else {
            panic!("the stream has room");
        };
        let ControlMessage::Open(open) = fixture.recv_control().await else {
            panic!("expected OPEN");
        };
        assert_eq!(body_zstd_marker(&open), on.then_some("v1"), "{index}");
        assert_eq!(registration.body_zstd, on);
        let after = fixture.body_zstd_streams();
        assert_eq!(after[0] - before[0], u64::from(on));
        assert_eq!(after[3] - before[3], u64::from(!on));
        fixture.registrations.push(*registration);
    }
}

/// Only calls that open while the relay is busy stay plain.
#[tokio::test]
async fn an_open_from_a_busy_relay_does_not_name_body_zstd() {
    let mut fixture = HttpFixture::new(1).await;
    fixture.select_body_zstd(true, true);
    for (index, busy) in [(1, false), (2, true), (3, false)] {
        let outcomes = fixture.actor.http_forward_diagnostics.body_zstd();
        outcomes.busy().set(busy);
        let before = fixture.body_zstd_streams();
        let Ok(HttpAdmission::Admitted(registration)) = fixture
            .start_http_request(index, crate::actor::HttpOpening::Proxy)
            .await
        else {
            panic!("the stream has room");
        };
        let ControlMessage::Open(open) = fixture.recv_control().await else {
            panic!("expected OPEN");
        };
        assert_eq!(body_zstd_marker(&open), (!busy).then_some("v1"), "{index}");
        assert_eq!(registration.body_zstd, !busy);
        let after = fixture.body_zstd_streams();
        assert_eq!(after[0] - before[0], u64::from(!busy));
        assert_eq!(after[4] - before[4], u64::from(busy));
        fixture.registrations.push(*registration);
    }
}

#[tokio::test]
async fn a_filesystem_open_never_names_body_zstd() {
    let mut fixture = HttpFixture::new(0).await;
    fixture.select_body_zstd(true, true);
    let now = Utc::now();
    let mut grant = fixture.grant(now);
    grant
        .permissions
        .operations
        .insert(crate::FS_SESSION_OPERATION.to_owned());
    let consumer = AuthenticatedConsumer {
        tenant_id: grant.tenant_id,
        principal_id: grant.principal_id,
    };
    let (response, _reply) = oneshot::channel();
    fixture.actor.open_consumer_stream(
        consumer,
        fixture.key.device_id,
        grant.service_id,
        grant,
        now + Duration::seconds(30),
        None,
        StreamAdmissionReply::Fs {
            response,
            capabilities: "read".to_owned(),
        },
    );
    let ControlMessage::Open(open) = fixture.recv_control().await else {
        panic!("expected OPEN");
    };
    assert_eq!(body_zstd_marker(&open), None);
    assert_eq!(fixture.body_zstd_streams(), [0; 5]);
}

/// The answer after a wait for capacity comes from the retried request, so it
/// must still carry the caller's permission, and only that.
#[tokio::test]
async fn a_request_that_waited_for_capacity_keeps_its_body_zstd_permission() {
    for allow in [true, false] {
        let mut fixture = HttpFixture::new(1).await;
        fixture.actor.options.limits.max_streams_per_device = 1;
        fixture
            .actor
            .session_mut(&fixture.key)
            .unwrap()
            .http_openings = Reservations::negotiated_profile(true, true);
        fixture.select_body_zstd(true, allow);
        let mut options = fixture.actor.options.clone();
        options.shutdown = tokio_util::sync::CancellationToken::new();
        let mut handle = crate::actor::RelayHandle::spawn(options, fixture.actor.catalog.clone());
        let _ = handle.shutdown().await;
        handle.speak_to_for_test(&mut fixture.actor);
        let grant = fixture.grant(Utc::now());
        let consumer = AuthenticatedConsumer {
            tenant_id: grant.tenant_id,
            principal_id: grant.principal_id,
        };
        let waiting = tokio::spawn(async move {
            handle
                .open_http_stream(
                    consumer,
                    grant.device_id,
                    grant.service_id,
                    grant,
                    Utc::now() + Duration::seconds(30),
                    crate::actor::HttpRoute::Local(crate::actor::HttpOpening::Proxy),
                    allow,
                )
                .await
        });
        let command = fixture.actor.rx.recv().await.unwrap();
        fixture.actor.handle(command).await;
        assert!(fixture.control_rx.is_empty(), "nothing opens while full");
        fixture.reset_and_forget(1, 1).await;
        let retry = tokio::time::timeout(StdDuration::from_secs(1), fixture.actor.rx.recv())
            .await
            .unwrap()
            .unwrap();
        fixture.actor.handle(retry).await;
        let registration = waiting.await.unwrap().unwrap();
        let ControlMessage::Open(open) = fixture.recv_control().await else {
            panic!("expected OPEN");
        };
        assert_eq!(body_zstd_marker(&open), allow.then_some("v1"));
        assert_eq!(registration.body_zstd, allow);
    }
}

/// A fixed POST that takes an opening slot is confirmed before the exit
/// answers. Its nonce covers all of the OPEN metadata, so the marker must
/// already be there.
#[tokio::test]
async fn a_reserved_post_is_confirmed_over_the_body_zstd_marker() {
    let mut fixture = HttpFixture::new(1).await;
    let mut offers = Reservations::negotiated_profile(true, true);
    let mut previous = Opened::new(
        "prior",
        "request",
        &fixture.key.session_id,
        EPOCH,
        1,
        "op",
        4096,
        4096,
    );
    previous.http_open_generation = Some(GENERATION);
    offers.observe(&previous, GENERATION, std::time::Instant::now());
    fixture
        .actor
        .session_mut(&fixture.key)
        .unwrap()
        .http_openings = offers;
    fixture.select_body_zstd(true, true);
    let Ok(HttpAdmission::Admitted(registration)) = fixture
        .start_http_request(1, crate::actor::HttpOpening::FixedPost(2048))
        .await
    else {
        panic!("the reserved stream is admitted locally");
    };
    assert!(registration.body_zstd);
    fixture.registrations.push(*registration);
    let ControlMessage::Open(open) = fixture.recv_control().await else {
        panic!("expected OPEN");
    };
    assert_eq!(body_zstd_marker(&open), Some("v1"));
    assert_eq!(open.metadata[http_open::RESERVATION], "prior");
    // Sizes stay those of the original body.
    assert_eq!(open.metadata[http_open::POST_BYTES_KEY], "2048");
    let command = tokio::time::timeout(StdDuration::from_secs(2), fixture.actor.rx.recv())
        .await
        .unwrap()
        .unwrap();
    fixture.actor.handle(command).await;
    let ControlMessage::AuthorizationConfirmed(confirmed) = fixture.recv_control().await else {
        panic!("expected the early confirmation");
    };
    let owner = wire::owner_id(&fixture.actor.session_for(&fixture.key).unwrap().owner);
    // What the exit computes from the OPEN it received.
    assert_eq!(confirmed.nonce, http_open::nonce(&open, &owner, GENERATION));
    let mut unmarked = open.clone();
    unmarked
        .metadata
        .remove(tunnel_protocol::HTTP_BODY_ZSTD_KEY);
    assert_ne!(
        confirmed.nonce,
        http_open::nonce(&unmarked, &owner, GENERATION),
        "the nonce covers the marker"
    );
}
