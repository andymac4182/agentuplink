//! M4-47 regressions for legitimate HTTP response DATA at the session budget.
//!
//! The fixture deliberately uses the actor's normal HTTP admission,
//! catalog-backed authorization challenge, request writer, DATA receiver and
//! consumer read paths.  The only synthetic part is the connector's bounded
//! frame source; every frame still enters `inbound_data` with a real carrier.

use std::{collections::BTreeSet, sync::Arc, time::Duration as StdDuration};

use chrono::{Duration, Utc};
use tokio::sync::{mpsc, oneshot};
use tunnel_catalog::{
    AuthenticatedConsumer, Catalog, CatalogFixture, CredentialRecord, DeviceIdentity,
    FixtureDevice, GrantSnapshot, GrantSpec, MembershipRecord, MembershipRole, MemoryCatalog,
    OwnerClaimRequest, PermissionSet, ServiceSpec, SharedCatalog, TenantRecord, UserRecord,
};
use tunnel_http_forward::{
    END_RECORD, HttpVersion, Method, Phase, RequestEvent, RequestHead, RequestPolicy,
    RequestReader, ResponseEvent, ResponseHead, ResponsePolicy, ResponseReader, encode_body,
    encode_request_head, encode_response_head,
};
use tunnel_protocol::{
    AuthorizationChallenge, ControlMessage, Direction, Frame, FrameKind, Opened, SequenceError,
    StreamState, reset_reason,
};
use uuid::Uuid;

use super::stream_identity_tests::admitted_control_actor;
use super::{
    CarrierKey, ControlOutbound, DataCarrier, DataOutbound, HttpRead, HttpStreamRegistration,
    RelayActor, RuntimeProfile, SessionKey, StreamAdmissionReply, runtime::StreamTerminalCause,
    wire,
};

const STREAM_COUNT: usize = 33;
const SLOW_STREAMS: usize = 31;
const WINDOW: usize = wire::M2_INITIAL_WINDOW_BYTES;
const EPOCH: u64 = 1;
const GENERATION: u64 = 1;

struct HttpFixture {
    actor: RelayActor,
    key: SessionKey,
    carrier: CarrierKey,
    control_rx: mpsc::Receiver<ControlOutbound>,
    data_rx: mpsc::Receiver<DataOutbound>,
    registrations: Vec<HttpStreamRegistration>,
    connectors: Vec<StreamState>,
}

impl HttpFixture {
    async fn new(stream_count: usize) -> Self {
        let now = Utc::now();
        let tenant_id = Uuid::from_u128(0x4_4701);
        let device_id = Uuid::from_u128(0x4_4702);
        let principal_id = Uuid::from_u128(0x4_4703);
        let service_id = Uuid::from_u128(0x4_4704);
        let credential_id = Uuid::from_u128(0x4_4705);
        let session_id = format!("m4-47-http-{stream_count}");
        let spki = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let key = SessionKey {
            tenant_id,
            device_id,
            session_id: session_id.clone(),
            epoch: EPOCH,
        };
        let catalog = MemoryCatalog::new();
        catalog
            .seed_fixture(&CatalogFixture {
                tenants: vec![TenantRecord {
                    tenant_id,
                    display_name: "m4-47-tenant".into(),
                    active: true,
                }],
                users: vec![UserRecord {
                    user_id: principal_id,
                    display_name: "m4-47-user".into(),
                }],
                memberships: vec![MembershipRecord {
                    tenant_id,
                    user_id: principal_id,
                    role: MembershipRole::Member,
                    active: true,
                }],
                devices: vec![FixtureDevice {
                    tenant_id,
                    device_id,
                    owner_user_id: principal_id,
                    display_name: "m4-47-device".into(),
                    active: true,
                    last_seen_at: Some(now),
                }],
                credentials: vec![CredentialRecord {
                    tenant_id,
                    device_id,
                    credential_id,
                    spki_fingerprint: spki.into(),
                    serial: Some("m4-47".into()),
                    not_before: now - Duration::minutes(1),
                    expires_at: now + Duration::hours(1),
                    revoked_at: None,
                    active: true,
                }],
                services: vec![ServiceSpec {
                    tenant_id,
                    device_id,
                    service_id,
                    service_type: crate::HTTP_FORWARD_SERVICE_TYPE.into(),
                    display_name: "m4-47-http".into(),
                    capabilities: serde_json::json!({
                        "operations": [crate::HTTP_FORWARD_OPERATION]
                    }),
                    version: 1,
                    active: true,
                }],
                grants: vec![GrantSpec {
                    tenant_id,
                    principal_id,
                    device_id,
                    service_id,
                    permissions: PermissionSet {
                        operations: BTreeSet::from([crate::HTTP_FORWARD_OPERATION.into()]),
                    },
                    constraints: serde_json::json!({}),
                    expires_at: Some(now + Duration::hours(1)),
                    active: true,
                }],
                ..CatalogFixture::default()
            })
            .await
            .expect("seed M4-47 catalog");
        catalog
            .claim_owner(&OwnerClaimRequest {
                deployment_incarnation: "test-incarnation".into(),
                tenant_id,
                device_id,
                node_id: "test-node".into(),
                boot_id: "test-boot".into(),
                session_id,
                lease_expires_at: now + Duration::seconds(30),
            })
            .await
            .expect("claim M4-47 owner");

        let identity = DeviceIdentity {
            tenant_id,
            device_id,
            owner_user_id: principal_id,
            credential_id,
            spki_fingerprint: spki.into(),
            credential_not_before: now - Duration::minutes(1),
            expires_at: now + Duration::hours(1),
            credential_revoked_at: None,
            device_active: true,
            credential_active: true,
            device_version: 1,
            owner_epoch: 1,
            last_seen_at: Some(now),
        };
        let (mut actor, control) = admitted_control_actor(identity, key.clone());
        actor.catalog = Arc::new(catalog) as SharedCatalog;

        let (data_tx, data_rx) = mpsc::channel(actor.options.limits.max_queue_messages);
        let carrier = CarrierKey {
            session: key.clone(),
            generation: GENERATION,
            connection_id: "m4-47-data".into(),
        };
        let session = actor
            .sessions
            .get_mut(&key.scope())
            .expect("fixture session");
        session.profile = RuntimeProfile::M2;
        session.generation = GENERATION;
        session.connection_id = carrier.connection_id.clone();
        session.active_carrier = Some(DataCarrier {
            context: carrier.context(),
            tx: data_tx,
        });

        let mut fixture = Self {
            actor,
            key,
            carrier,
            control_rx: control.rx,
            data_rx,
            registrations: Vec::with_capacity(stream_count),
            connectors: Vec::with_capacity(stream_count),
        };
        for index in 0..stream_count {
            let registration = fixture.admit_http(index).await;
            let stream_id = registration.base.stream_id;
            assert_eq!(stream_id, index as u64 + 1);
            fixture.registrations.push(registration);
            fixture
                .connectors
                .push(StreamState::new(stream_id, WINDOW as u64).expect("connector state"));
            fixture.send_request(stream_id).await;
            assert_eq!(fixture.session_budget().0, 0, "request ACK releases replay");
        }
        fixture
    }

    fn grant(&self, now: chrono::DateTime<Utc>) -> GrantSnapshot {
        let session = self.actor.sessions.get(&self.key.scope()).expect("session");
        GrantSnapshot {
            tenant_id: self.key.tenant_id,
            principal_id: session.identity.owner_user_id,
            device_id: self.key.device_id,
            service_id: Uuid::from_u128(0x4_4704),
            revision: 1,
            permissions: PermissionSet {
                operations: BTreeSet::from([crate::HTTP_FORWARD_OPERATION.into()]),
            },
            constraints: serde_json::json!({}),
            valid_until: now + Duration::hours(1),
            read_started_at: now,
        }
    }

    async fn admit_http(&mut self, index: usize) -> HttpStreamRegistration {
        let now = Utc::now();
        let consumer = AuthenticatedConsumer {
            tenant_id: self.key.tenant_id,
            principal_id: self
                .actor
                .sessions
                .get(&self.key.scope())
                .expect("session")
                .identity
                .owner_user_id,
        };
        let service_id = Uuid::from_u128(0x4_4704);
        let (open_tx, open_rx) = oneshot::channel();
        self.actor.open_consumer_stream(
            consumer,
            self.key.device_id,
            service_id,
            self.grant(now),
            now + Duration::seconds(30),
            Some(format!("m4-47-request-{index}")),
            StreamAdmissionReply::Http(open_tx),
        );
        let registration = tokio::time::timeout(StdDuration::from_secs(1), open_rx)
            .await
            .expect("HTTP admission reply timeout")
            .expect("HTTP admission reply")
            .expect("HTTP stream admitted");
        let open = self.recv_control().await;
        let open_message_id = match open {
            ControlMessage::Open(open) => open.message_id,
            other => panic!("expected OPEN, got {other:?}"),
        };
        self.actor
            .inbound_control(
                self.key.clone(),
                ControlMessage::Opened(Opened::new(
                    format!("m4-47-opened-{index}"),
                    open_message_id,
                    self.key.session_id.clone(),
                    self.key.epoch,
                    registration.base.stream_id,
                    registration.base.operation_id.clone(),
                    WINDOW as u64,
                    WINDOW as u64,
                )),
            )
            .await;
        let challenge = AuthorizationChallenge::new(
            format!("m4-47-challenge-message-{index}"),
            self.key.session_id.clone(),
            self.key.epoch,
            registration.base.stream_id,
            format!("m4-47-challenge-{index}"),
            format!("m4-47-nonce-{index}"),
            service_id.to_string(),
            wire::permission_digest(&self.grant(now), &service_id.to_string()),
            1,
        );
        self.actor
            .inbound_control(
                self.key.clone(),
                ControlMessage::AuthorizationChallenge(challenge),
            )
            .await;
        let command = tokio::time::timeout(StdDuration::from_secs(1), self.actor.rx.recv())
            .await
            .expect("authorization command timeout")
            .expect("authorization command");
        self.actor.handle(command).await;
        assert!(matches!(
            self.recv_control().await,
            ControlMessage::AuthorizationConfirmed(_)
        ));
        registration
    }

    async fn recv_control(&mut self) -> ControlMessage {
        let Some(ControlOutbound::Text(mut text)) =
            tokio::time::timeout(StdDuration::from_secs(2), self.control_rx.recv())
                .await
                .expect("expected a control message")
        else {
            panic!("control queue closed");
        };
        let message = wire::parse_control(text.as_bytes()).expect("bounded control decodes");
        text.release();
        message
    }

    fn drain_control(&mut self) -> Vec<ControlMessage> {
        let mut messages = Vec::new();
        while let Ok(item) = self.control_rx.try_recv() {
            if let ControlOutbound::Text(mut text) = item {
                messages.push(wire::parse_control(text.as_bytes()).expect("control decodes"));
                text.release();
            }
        }
        messages
    }

    fn drain_data(&mut self) -> Vec<Frame> {
        let mut frames = Vec::new();
        while let Ok(item) = self.data_rx.try_recv() {
            match item {
                DataOutbound::Binary(mut bytes) => {
                    frames.push(Frame::decode(bytes.as_slice()).expect("data frame decodes"));
                    bytes.release();
                }
                DataOutbound::Barrier(_) | DataOutbound::Close => {}
            }
        }
        frames
    }

    async fn inbound(&mut self, frame: Frame) {
        self.actor
            .inbound_data(
                self.carrier.clone(),
                frame.encode().expect("connector frame encodes"),
            )
            .await;
    }

    async fn response_data(&mut self, stream_id: u64, sequence: u64, payload: &[u8]) -> Vec<Frame> {
        assert!(
            self.stream(stream_id)
                .authorized_until
                .is_some_and(|end| end > std::time::Instant::now())
        );
        let frame = Frame::data(
            self.key.epoch,
            self.carrier.generation,
            stream_id,
            sequence,
            2,
            payload.to_vec(),
        );
        let direction = Direction::ConnectorToRelay;
        self.connectors[stream_id as usize - 1]
            .send_frame(direction, &frame)
            .expect("connector has credit");
        self.stream(stream_id)
            .sequence
            .clone()
            .receive_frame(direction, &frame)
            .expect("receiver accepts before charging");
        self.inbound(frame).await;
        let replies = self.drain_data();
        for reply in &replies {
            assert_eq!(
                reply.stream_id, stream_id,
                "response never resets a sibling"
            );
            self.connectors[stream_id as usize - 1]
                .receive_frame(Direction::RelayToConnector, reply)
                .expect("valid relay reply");
        }
        replies
    }

    async fn read_chunk(&mut self, stream_id: u64) -> Vec<u8> {
        let operation_id = self.registration(stream_id).base.operation_id.clone();
        let prior = self
            .stream(stream_id)
            .sequence
            .direction(Direction::ConnectorToRelay)
            .receive_credit();
        let (tx, rx) = oneshot::channel();
        self.actor
            .read_http_stream(&self.key, stream_id, &operation_id, tx);
        let read = tokio::time::timeout(StdDuration::from_secs(2), rx)
            .await
            .expect("reader blocked")
            .expect("HTTP read reply");
        let HttpRead::Data(bytes) = read else {
            panic!("expected a buffered HTTP chunk");
        };
        let updates = self.drain_data();
        assert_eq!(updates.len(), 1, "one read emits one WINDOW_UPDATE");
        assert_eq!(updates[0].kind, FrameKind::WindowUpdate);
        assert_eq!(updates[0].stream_id, stream_id);
        assert_eq!(updates[0].window, prior + bytes.len() as u64);
        self.connectors[stream_id as usize - 1]
            .receive_frame(Direction::RelayToConnector, &updates[0])
            .expect("connector applies credit");
        bytes
    }

    async fn send_request(&mut self, stream_id: u64) {
        let operation_id = self.registration(stream_id).base.operation_id.clone();
        let (tx, rx) = oneshot::channel();
        self.actor.write_echo_stream(
            self.key.clone(),
            stream_id,
            operation_id.clone(),
            request_bytes(),
            tx,
        );
        assert!(
            tokio::time::timeout(StdDuration::from_secs(2), rx)
                .await
                .expect("request writer stalled")
                .expect("HTTP write reply")
                .is_ok()
        );
        assert!(
            self.actor
                .finish_http_stream(&self.key, stream_id, &operation_id,)
        );
        let frames = self.drain_data();
        assert_eq!(
            frames.iter().map(|frame| frame.kind).collect::<Vec<_>>(),
            vec![FrameKind::Data, FrameKind::Fin]
        );
        for frame in frames {
            let connector = &mut self.connectors[stream_id as usize - 1];
            connector
                .receive_frame(Direction::RelayToConnector, &frame)
                .expect("connector receives request");
            connector
                .mark_delivered(Direction::RelayToConnector, frame.sequence)
                .expect("request consumed");
            self.inbound(Frame::ack(
                self.key.epoch,
                self.carrier.generation,
                stream_id,
                frame.sequence,
            ))
            .await;
            let _ = self.drain_data();
        }
    }

    async fn reset_and_forget(&mut self, stream_id: u64, peer_sequence: u64) {
        let operation_id = self.registration(stream_id).base.operation_id.clone();
        let outcome = self.actor.reset_http_stream(
            &self.key,
            stream_id,
            &operation_id,
            reset_reason::ADAPTER_FAILURE,
        );
        assert!(outcome.accepted, "local stream reset accepted");
        let frames = self.drain_data();
        let reset = frames
            .iter()
            .find(|frame| frame.kind == FrameKind::Reset)
            .expect("local RESET queued");
        assert_eq!(reset.sequence, 3, "RESET follows request FIN");
        assert_eq!(reset.ack, peer_sequence.saturating_sub(1));
        self.inbound(Frame::ack(
            self.key.epoch,
            self.carrier.generation,
            stream_id,
            reset.sequence,
        ))
        .await;
        let _ = self.drain_data();
        self.inbound(Frame::reset(
            self.key.epoch,
            self.carrier.generation,
            stream_id,
            peer_sequence,
            reset.sequence,
            reset_reason::ADAPTER_FAILURE,
        ))
        .await;
        let replies = self.drain_data();
        assert!(replies.iter().any(|frame| {
            frame.kind == FrameKind::Ack
                && frame.stream_id == stream_id
                && frame.ack == peer_sequence
        }));
        assert!(self
            .drain_control()
            .iter()
            .any(|message| matches!(message, ControlMessage::StreamForget(forget) if forget.stream_id == stream_id)));
        assert!(
            !self
                .actor
                .sessions
                .get(&self.key.scope())
                .is_some_and(|session| session.streams.contains_key(&stream_id))
        );
    }

    fn registration(&self, stream_id: u64) -> &HttpStreamRegistration {
        self.registrations
            .iter()
            .find(|registration| registration.base.stream_id == stream_id)
            .expect("stream registration")
    }

    fn session_budget(&self) -> (usize, usize) {
        let session = self.actor.sessions.get(&self.key.scope()).expect("session");
        (
            session.queue_budget.used(),
            session.queue_budget.data_limit(),
        )
    }

    fn stream(&self, stream_id: u64) -> &super::M2Stream {
        self.actor
            .sessions
            .get(&self.key.scope())
            .expect("session")
            .streams
            .get(&stream_id)
            .expect("stream")
    }

    fn assert_boundary(&self) {
        let (used, data_limit) = self.session_budget();
        assert_eq!(
            used, data_limit,
            "31 unread response windows fill data lane"
        );
        let charged: usize = (1..=SLOW_STREAMS as u64)
            .map(|stream_id| self.stream(stream_id).budget_bytes)
            .sum();
        assert_eq!(charged, data_limit);
        for stream_id in 1..=SLOW_STREAMS as u64 {
            let stream = self.stream(stream_id);
            let http = stream.http.as_ref().expect("HTTP state");
            assert_eq!(http.buffered(), WINDOW);
            assert_eq!(stream.budget_bytes, WINDOW);
            assert!(stream.pending_records.is_empty());
            assert_eq!(stream.pending_record_bytes, 0);
            let receive = stream.sequence.direction(Direction::ConnectorToRelay);
            let snapshot = receive.snapshot();
            assert_eq!(snapshot.recv_contiguous, 2);
            assert_eq!(snapshot.delivered_contiguous, 2);
            assert_eq!(snapshot.received_bytes, WINDOW as u64);
            assert_eq!(snapshot.receive_credit, WINDOW as u64);
            assert_eq!(receive.ready_len(), 0);
            assert_eq!(receive.reorder_len(), 0);
            assert_eq!(receive.reorder_bytes(), 0);
            let send = stream.sequence.direction(Direction::RelayToConnector);
            assert_eq!(send.replay_bytes(), 0);
            assert_eq!(send.peer_acked(), 2);
        }
    }
}

fn request_bytes() -> Vec<u8> {
    let mut policy = RequestPolicy::new(1 << 20).expect("request policy");
    policy
        .allow_route(Method::Get, "/m4-47")
        .expect("request route");
    policy.allow_http_version(HttpVersion::Http11);
    let head = RequestHead {
        method: Method::Get,
        path: "/m4-47".into(),
        query: String::new(),
        http_version: HttpVersion::Http11,
        headers: vec![],
        body_length: Some(0),
    };
    let mut bytes = Vec::new();
    encode_request_head(&head, &policy, &mut bytes).expect("request head encodes");
    bytes.extend_from_slice(&END_RECORD);

    let mut reader = RequestReader::new(policy);
    let mut input = bytes.as_slice();
    let mut saw_head = false;
    let mut saw_end = false;
    while !input.is_empty() {
        match reader.read(&mut input).expect("request decodes") {
            Some(RequestEvent::Head(decoded)) => {
                assert_eq!(decoded.method, Method::Get);
                assert_eq!(decoded.path, "/m4-47");
                saw_head = true;
            }
            Some(RequestEvent::End) => saw_end = true,
            Some(RequestEvent::Body(_)) => panic!("zero-length GET has no BODY"),
            None => assert!(input.is_empty()),
        }
    }
    reader.fin().expect("request outer FIN is valid");
    assert!(saw_head && saw_end);
    bytes
}

fn response_bytes() -> Vec<u8> {
    let policy = ResponsePolicy::new(4 * 1024 * 1024).expect("response policy");
    let head = ResponseHead {
        status: 200,
        headers: Vec::new(),
        body_length: None,
    };
    let mut bytes = Vec::new();
    encode_response_head(&head, &policy, Method::Get, &mut bytes).expect("response head encodes");
    let body_len = WINDOW
        .saturating_sub(bytes.len())
        .saturating_sub(2 * tunnel_http_forward::RECORD_HEADER_LEN);
    encode_body(&vec![0x5a; body_len], &mut bytes);
    assert_eq!(
        bytes.len(),
        WINDOW,
        "response window is exactly 131072 bytes"
    );

    let mut reader = ResponseReader::new(policy, Method::Get);
    let mut head_events = 0;
    let mut body_events = 0;
    let mut body_bytes = 0;
    {
        // Give the incremental decoder the complete fragment so BODY
        // events count wire records, not fragments of a single record.
        let mut input = bytes.as_slice();
        while !input.is_empty() {
            match reader.read(&mut input).expect("response decodes") {
                Some(ResponseEvent::Head(_)) => head_events += 1,
                Some(ResponseEvent::Body(body)) => {
                    body_events += 1;
                    body_bytes += body.len();
                }
                Some(ResponseEvent::End) => panic!("streaming response has no END"),
                None => assert!(input.is_empty()),
            }
        }
    }
    assert_eq!(head_events, 1);
    assert_eq!(body_events, 2, "the full response has two BODY records");
    assert_eq!(body_bytes, body_len);
    assert_eq!(reader.phase(), Phase::Body, "no fabricated response END");
    bytes
}

#[tokio::test]
async fn m4_47_exact_saturation_scopes_overload_and_forgets_only_target() {
    let mut fixture = HttpFixture::new(STREAM_COUNT).await;
    let response = response_bytes();
    let first = &response[..WINDOW / 2];
    let second = &response[WINDOW / 2..];
    let sibling = 33;
    let target = 32;

    assert_eq!(fixture.response_data(sibling, 1, first).await.len(), 1);
    assert_eq!(fixture.read_chunk(sibling).await.len(), WINDOW / 2);
    for stream_id in 1..=SLOW_STREAMS as u64 {
        assert_eq!(fixture.response_data(stream_id, 1, first).await.len(), 1);
        assert_eq!(fixture.response_data(stream_id, 2, second).await.len(), 1);
    }
    fixture.assert_boundary();

    let frames = fixture.response_data(target, 1, first).await;
    assert_eq!(frames.len(), 2, "scoped overload emits ACK and RESET");
    assert_eq!(frames[0].kind, FrameKind::Ack);
    assert_eq!(frames[0].stream_id, target);
    assert_eq!(frames[0].ack, 1, "ACK includes discarded DATA");
    let reset = frames
        .iter()
        .find(|frame| frame.kind == FrameKind::Reset)
        .expect("overloaded stream RESET");
    assert_eq!(
        reset.reset_reason().expect("well-formed RESET"),
        Some(reset_reason::ADAPTER_FAILURE)
    );
    assert_eq!(reset.sequence, 3, "RESET follows DATA and request FIN");
    assert_eq!(reset.ack, 1, "RESET carries cumulative receive ACK");
    assert!(fixture.actor.sessions.contains_key(&fixture.key.scope()));
    assert!(fixture.registration(target).base.closed.is_cancelled());
    assert!(fixture.stream(sibling).http.is_some());
    assert!(!fixture.stream(sibling).closed.is_cancelled());
    let terminal = fixture
        .actor
        .stream_terminal_events
        .iter()
        .find(|event| event.stream_id == target)
        .expect("target terminal latch");
    assert_eq!(terminal.cause, Some(StreamTerminalCause::QueueExhausted));
    assert_eq!(terminal.last_emitted_relay_to_connector, 3);
    assert_eq!(terminal.recv_contiguous_connector_to_relay, 1);

    fixture
        .inbound(Frame::ack(
            fixture.key.epoch,
            fixture.carrier.generation,
            target,
            3,
        ))
        .await;
    let _ = fixture.drain_data();
    fixture
        .inbound(Frame::reset(
            fixture.key.epoch,
            fixture.carrier.generation,
            target,
            2,
            3,
            reset_reason::ADAPTER_FAILURE,
        ))
        .await;
    assert!(
        fixture
            .drain_data()
            .iter()
            .any(|frame| frame.kind == FrameKind::Ack
                && frame.stream_id == target
                && frame.ack == 2)
    );
    assert!(fixture
        .drain_control()
        .iter()
        .any(|message| matches!(message, ControlMessage::StreamForget(forget) if forget.stream_id == target)));
    assert!(
        !fixture
            .actor
            .sessions
            .get(&fixture.key.scope())
            .is_some_and(|session| session.streams.contains_key(&target))
    );
    assert!(fixture.actor.sessions.contains_key(&fixture.key.scope()));
    assert!(fixture.stream(sibling).http.is_some());
    fixture.assert_boundary();
    assert_eq!(fixture.read_chunk(1).await, first);
    let replies = fixture.response_data(sibling, 2, second).await;
    assert_eq!(replies.len(), 1);
    assert_eq!(replies[0].kind, FrameKind::Ack);
    assert_eq!(replies[0].ack, 2);
    assert_eq!(fixture.read_chunk(sibling).await, second);
    for stream_id in 1..=SLOW_STREAMS as u64 {
        fixture.reset_and_forget(stream_id, 3).await;
    }
    fixture.reset_and_forget(sibling, 3).await;
    assert_eq!(
        fixture.session_budget().0,
        0,
        "all teardown charges settled"
    );
}

#[tokio::test]
async fn m4_47_consumer_read_makes_room_for_target_and_sibling() {
    let mut fixture = HttpFixture::new(STREAM_COUNT).await;
    let response = response_bytes();
    let first = &response[..WINDOW / 2];
    let second = &response[WINDOW / 2..];
    let sibling = 33;
    let target = 32;

    assert_eq!(fixture.response_data(sibling, 1, first).await.len(), 1);
    assert_eq!(fixture.read_chunk(sibling).await.len(), WINDOW / 2);
    for stream_id in 1..=SLOW_STREAMS as u64 {
        assert_eq!(fixture.response_data(stream_id, 1, first).await.len(), 1);
        assert_eq!(fixture.response_data(stream_id, 2, second).await.len(), 1);
    }
    fixture.assert_boundary();

    assert_eq!(fixture.read_chunk(1).await.len(), WINDOW / 2);
    assert_eq!(
        fixture.session_budget().0,
        fixture.session_budget().1 - WINDOW / 2
    );
    let target_frames = fixture.response_data(target, 1, first).await;
    assert_eq!(target_frames.len(), 1);
    assert_eq!(target_frames[0].kind, FrameKind::Ack);
    assert_eq!(target_frames[0].ack, 1);
    assert!(fixture.actor.sessions.contains_key(&fixture.key.scope()));
    assert_eq!(
        fixture
            .stream(target)
            .http
            .as_ref()
            .expect("target HTTP")
            .buffered(),
        WINDOW / 2
    );

    assert_eq!(fixture.read_chunk(2).await.len(), WINDOW / 2);
    let sibling_frames = fixture.response_data(sibling, 2, second).await;
    assert_eq!(sibling_frames.len(), 1);
    assert_eq!(sibling_frames[0].kind, FrameKind::Ack);
    assert_eq!(sibling_frames[0].ack, 2);
    assert_eq!(fixture.read_chunk(sibling).await.len(), WINDOW / 2);
    assert!(fixture.actor.sessions.contains_key(&fixture.key.scope()));
    assert!(!fixture.stream(sibling).closed.is_cancelled());
    assert_eq!(
        fixture
            .stream(target)
            .http
            .as_ref()
            .expect("target HTTP")
            .buffered(),
        WINDOW / 2
    );

    for stream_id in 1..=SLOW_STREAMS as u64 {
        fixture.reset_and_forget(stream_id, 3).await;
    }
    fixture.reset_and_forget(target, 2).await;
    fixture.reset_and_forget(sibling, 3).await;
    assert_eq!(
        fixture.session_budget().0,
        0,
        "all teardown charges settled"
    );
}

#[tokio::test]
async fn m4_47_credit_violation_still_fences_session() {
    let mut fixture = HttpFixture::new(1).await;
    let response = response_bytes();
    assert_eq!(
        fixture
            .response_data(1, 1, &response[..WINDOW / 2])
            .await
            .len(),
        1
    );
    assert_eq!(
        fixture
            .response_data(1, 2, &response[WINDOW / 2..])
            .await
            .len(),
        1
    );
    assert!(fixture.session_budget().0 < fixture.session_budget().1);
    let frame = Frame::data(
        fixture.key.epoch,
        fixture.carrier.generation,
        1,
        3,
        2,
        vec![0x01],
    );
    let direction = Direction::ConnectorToRelay;
    let error = SequenceError::CreditExceeded {
        limit: WINDOW as u64,
        attempted: WINDOW as u64 + 1,
    };
    assert_eq!(
        fixture.connectors[0].send_frame(direction, &frame),
        Err(error.clone())
    );
    assert_eq!(
        fixture
            .stream(1)
            .sequence
            .clone()
            .receive_frame(direction, &frame),
        Err(error)
    );
    fixture.inbound(frame).await;
    assert!(!fixture.actor.sessions.contains_key(&fixture.key.scope()));
    assert_eq!(
        fixture
            .actor
            .session_terminal_events
            .back()
            .map(|event| event.reason),
        Some("INVALID_SEQUENCE")
    );
}

#[tokio::test]
async fn m4_47_malformed_frame_still_fences_session() {
    let mut fixture = HttpFixture::new(1).await;
    let mut bytes = Frame::data(
        fixture.key.epoch,
        fixture.carrier.generation,
        1,
        1,
        2,
        vec![0x01],
    )
    .encode()
    .expect("valid frame encodes");
    bytes[0] = 0;
    fixture
        .actor
        .inbound_data(fixture.carrier.clone(), bytes)
        .await;
    assert!(!fixture.actor.sessions.contains_key(&fixture.key.scope()));
    assert_eq!(
        fixture
            .actor
            .session_terminal_events
            .back()
            .map(|event| event.reason),
        Some("INVALID_FRAME")
    );
}
