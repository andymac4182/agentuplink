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
const SLOW_STREAMS: usize = 10;
const TARGET: u64 = SLOW_STREAMS as u64 + 1;
const SIBLING: u64 = TARGET + 1;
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
        Self::with_features(stream_count, &[]).await
    }

    async fn with_features(stream_count: usize, features: &[String]) -> Self {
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
        session.http_windows =
            super::http_stream::HttpWindows::negotiate(&session.queue_budget, features);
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
            fixture.send_request(stream_id).await;
            assert_eq!(fixture.session_budget().0, 0, "request ACK releases replay");
        }
        fixture
    }

    /// At the default limits, an HTTP-only response burst no longer
    /// overcommits the whole lane. Real unacknowledged uploads share that
    /// lane. Hold 21 of their windows in replay before filling the ten
    /// slow readers. The target and sibling retain their full windows.
    async fn with_upload_replay() -> Self {
        let mut fixture = Self::with_features(
            SIBLING as usize,
            &[tunnel_protocol::HTTP_WINDOW_SPLIT_FEATURE.to_owned()],
        )
        .await;
        let request = pending_upload(WINDOW);
        for index in SIBLING as usize..STREAM_COUNT {
            let registration = fixture.admit_http(index).await;
            let id = registration.base.stream_id;
            let op = registration.base.operation_id.clone();
            fixture.registrations.push(registration);
            for chunk in request.chunks(tunnel_protocol::MAX_PAYLOAD_LEN) {
                let (tx, rx) = oneshot::channel();
                fixture.actor.write_echo_stream(
                    fixture.key.clone(),
                    id,
                    op.clone(),
                    chunk.to_vec(),
                    tx,
                );
                assert!(
                    tokio::time::timeout(StdDuration::from_secs(2), rx)
                        .await
                        .unwrap()
                        .unwrap()
                        .is_ok()
                );
                let frames = fixture.drain_data();
                assert_eq!(frames.len(), 1);
                assert_eq!(frames[0].kind, FrameKind::Data);
                assert_eq!(frames[0].stream_id, id);
                // The real sender retained this payload until its ACK.
                // Receipt here only verifies the peer's credit and order.
                fixture.connectors[index]
                    .receive_frame(Direction::RelayToConnector, &frames[0])
                    .expect("valid upload DATA");
            }
        }
        fixture
    }

    async fn retire_uploads(&mut self) {
        for id in SIBLING + 1..=STREAM_COUNT as u64 {
            self.reset_and_forget(id, 1).await;
        }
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

    fn use_legacy_queue(&mut self, bytes: usize) {
        let session = self.actor.sessions.get_mut(&self.key.scope()).unwrap();
        session.queue_budget = super::QueueBudget::new(bytes);
        session.http_windows =
            super::http_stream::HttpWindows::negotiate(&session.queue_budget, &[]);
    }

    /// Start a second request with a minimal queue and a connector
    /// that cannot split a full HTTP record. Nothing has reached the
    /// connector for this second request when the helper returns.
    async fn waiting_legacy_open(
        &mut self,
    ) -> (
        super::RelayHandle,
        tokio::task::JoinHandle<Result<HttpStreamRegistration, super::RelayError>>,
    ) {
        self.use_legacy_queue(256 * 1024);
        let first = self.admit_http(0).await;
        self.registrations.push(first);
        let mut options = self.actor.options.clone();
        options.shutdown = tokio_util::sync::CancellationToken::new();
        let mut handle = super::RelayHandle::spawn(options, self.actor.catalog.clone());
        let _ = handle.shutdown().await;
        handle.tx = self.actor.command_tx.clone();
        handle.cancel = tokio_util::sync::CancellationToken::new();
        handle.actor_completion = super::ActorCompletion::default();
        let requester = handle.clone();
        let grant = self.grant(Utc::now());
        let consumer = AuthenticatedConsumer {
            tenant_id: grant.tenant_id,
            principal_id: grant.principal_id,
        };
        let waiting = tokio::spawn(async move {
            requester
                .open_http_stream(
                    consumer,
                    grant.device_id,
                    grant.service_id,
                    grant,
                    Utc::now() + Duration::seconds(30),
                    Some("second".to_owned()),
                )
                .await
        });
        let command = self.actor.rx.recv().await.unwrap();
        self.actor.handle(command).await;
        tokio::task::yield_now().await;
        assert!(!waiting.is_finished());
        assert!(self.control_rx.is_empty());
        assert_eq!(self.actor.sessions[&self.key.scope()].streams.len(), 1);
        (handle, waiting)
    }

    async fn start_http(
        &mut self,
        index: usize,
    ) -> Result<super::HttpAdmission, super::RelayError> {
        let now = Utc::now();
        let grant = self.grant(now);
        let consumer = AuthenticatedConsumer {
            tenant_id: self.key.tenant_id,
            principal_id: grant.principal_id,
        };
        let (open_tx, open_rx) = oneshot::channel();
        self.actor.open_consumer_stream(
            consumer,
            self.key.device_id,
            grant.service_id,
            grant,
            now + Duration::seconds(30),
            Some(format!("m4-47-request-{index}")),
            StreamAdmissionReply::Http(open_tx),
        );
        tokio::time::timeout(StdDuration::from_secs(1), open_rx)
            .await
            .expect("HTTP admission reply timeout")
            .expect("HTTP admission reply")
    }

    async fn admit_http(&mut self, index: usize) -> HttpStreamRegistration {
        let now = Utc::now();
        let service_id = self.grant(now).service_id;
        let admission = self.start_http(index).await.expect("HTTP stream admitted");
        let super::HttpAdmission::Admitted(registration) = admission else {
            panic!("fixture stream should have an immediate admission");
        };
        let open = self.recv_control().await;
        let open = match open {
            ControlMessage::Open(open) => open,
            other => panic!("expected OPEN, got {other:?}"),
        };
        self.connectors.push(
            StreamState::with_credits(
                open.stream_id,
                open.initial_send_window,
                open.initial_receive_window,
            )
            .expect("connector state"),
        );
        self.actor
            .inbound_control(
                self.key.clone(),
                ControlMessage::Opened(Opened::new(
                    format!("m4-47-opened-{index}"),
                    open.message_id,
                    self.key.session_id.clone(),
                    self.key.epoch,
                    registration.base.stream_id,
                    registration.base.operation_id.clone(),
                    open.initial_receive_window,
                    open.initial_send_window,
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
            "unread responses and retained request replay fill the exact data lane"
        );
        let charged: usize = (1..=SLOW_STREAMS as u64)
            .chain(SIBLING + 1..=STREAM_COUNT as u64)
            .map(|stream_id| self.stream(stream_id).budget_bytes)
            .sum();
        assert_eq!(charged, data_limit);
        for id in SIBLING + 1..=STREAM_COUNT as u64 {
            let stream = self.stream(id);
            let send = stream.sequence.direction(Direction::RelayToConnector);
            assert_eq!(send.peer_acked(), 0);
            assert_eq!(send.replay_bytes(), WINDOW);
            assert_eq!(stream.budget_bytes, WINDOW);
        }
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

fn pending_upload(size: usize) -> Vec<u8> {
    let mut policy = RequestPolicy::new(1 << 20).unwrap();
    policy.allow_route(Method::Post, "/m4-47").unwrap();
    policy.allow_http_version(HttpVersion::Http11);
    let mut request = Vec::new();
    let head = RequestHead {
        method: Method::Post,
        path: "/m4-47".into(),
        query: String::new(),
        http_version: HttpVersion::Http11,
        headers: vec![],
        body_length: Some(size as u64),
    };
    encode_request_head(&head, &policy, &mut request).unwrap();
    let room = size - request.len();
    let records = room.div_ceil(tunnel_http_forward::MAX_RECORD_LEN);
    let body_len = room - records * tunnel_http_forward::RECORD_HEADER_LEN;
    encode_body(&vec![0x5a; body_len], &mut request);
    assert_eq!(request.len(), size);
    let mut input = request.as_slice();
    let mut reader = RequestReader::new(policy);
    while !input.is_empty() {
        reader.read(&mut input).expect("valid unfinished upload");
    }
    request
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
async fn prepared_http_data_checks_a_full_replay_after_the_reader_consumes_it() {
    let mut fixture =
        HttpFixture::with_features(1, &[tunnel_protocol::HTTP_WINDOW_SPLIT_FEATURE.to_owned()])
            .await;
    let payload = &response_bytes()[..tunnel_protocol::MAX_PAYLOAD_LEN];
    let frames = fixture.response_data(1, 1, payload).await;
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].kind, FrameKind::Ack);
    assert_eq!(fixture.read_chunk(1).await, payload);
    assert_eq!(fixture.session_budget().0, 0);

    // Prepare two independent reader commands before the actor processes
    // either. The last byte changes after the first command owns its copy.
    let mut bytes = Frame::data(EPOCH, GENERATION, 1, 1, 2, payload.to_vec())
        .encode()
        .unwrap();
    let matching = super::prepare_carrier_data(&bytes);
    *bytes.last_mut().unwrap() ^= 1;
    let conflicting = super::prepare_carrier_data(bytes);
    fixture
        .actor
        .handle(super::Command::InboundData {
            carrier: fixture.carrier.clone(),
            prepared: matching,
        })
        .await;
    assert!(
        fixture
            .drain_data()
            .iter()
            .all(|frame| frame.kind == FrameKind::Ack)
    );
    assert_eq!(fixture.stream(1).http.as_ref().unwrap().buffered(), 0);
    assert_eq!(fixture.session_budget().0, 0);
    fixture
        .actor
        .handle(super::Command::InboundData {
            carrier: fixture.carrier.clone(),
            prepared: conflicting,
        })
        .await;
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
async fn legacy_response_charges_only_the_received_payload_at_the_minimum_queue() {
    let mut fixture = HttpFixture::new(0).await;
    fixture.use_legacy_queue(256 * 1024);
    let first = fixture.admit_http(0).await;
    fixture.registrations.push(first);
    fixture.send_request(1).await;
    let chunk = &response_bytes()[..tunnel_http_forward::MAX_RECORD_LEN];
    let frames = fixture.response_data(1, 1, chunk).await;
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].kind, FrameKind::Ack);
    assert_eq!(fixture.session_budget(), (chunk.len(), 128 * 1024));
    assert_eq!(fixture.read_chunk(1).await, chunk);
    assert_eq!(fixture.session_budget().0, 0);
}

#[tokio::test]
async fn legacy_admission_counts_a_buffered_response_only_once() {
    let mut fixture = HttpFixture::new(0).await;
    fixture.use_legacy_queue(384 * 1024);
    // Three full records fit in three quarters of this 256 KiB data lane.
    // Fill each window before admitting the next reader.
    let response = response_bytes();
    for index in 0..3 {
        let registration = fixture.admit_http(index).await;
        let id = registration.base.stream_id;
        fixture.registrations.push(registration);
        fixture.send_request(id).await;
        let frames = fixture.response_data(id, 1, &response[..WINDOW / 2]).await;
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].kind, FrameKind::Ack);
    }
    assert_eq!(fixture.session_budget(), (192 * 1024, 256 * 1024));
    assert!(matches!(
        fixture.start_http(3).await,
        Ok(super::HttpAdmission::Wait(_))
    ));
    assert!(fixture.control_rx.is_empty());
}

#[tokio::test]
async fn legacy_admission_counts_unacknowledged_replay_until_the_ack() {
    let mut fixture = HttpFixture::new(0).await;
    fixture.use_legacy_queue(256 * 1024);

    let request = pending_upload(7 * 1024);
    // Five cancelled requests leave more than 32 KiB of replay on the
    // 128 KiB data lane. No response readers remain to wake a waiter.
    for index in 0..5 {
        let registration = fixture.admit_http(index).await;
        let id = registration.base.stream_id;
        let op = registration.base.operation_id.clone();
        fixture.registrations.push(registration);
        let (tx, rx) = oneshot::channel();
        fixture
            .actor
            .write_echo_stream(fixture.key.clone(), id, op.clone(), request.clone(), tx);
        assert!(
            tokio::time::timeout(StdDuration::from_secs(2), rx)
                .await
                .unwrap()
                .unwrap()
                .is_ok()
        );
        assert!(
            fixture
                .actor
                .reset_http_stream(&fixture.key, id, &op, reset_reason::CANCELLED)
                .accepted
        );
        fixture.actor.close_echo_stream(&fixture.key, id, &op);
        let frames = fixture.drain_data();
        assert_eq!(
            frames.iter().map(|f| f.kind).collect::<Vec<_>>(),
            [FrameKind::Data, FrameKind::Reset]
        );
        assert!(fixture.stream(id).closed.is_cancelled());
        assert!(fixture.stream(id).budget_bytes >= request.len());
    }
    assert!(fixture.session_budget().0 > 32 * 1024);
    assert!(matches!(
        fixture.start_http(5).await,
        Err(super::RelayError::StreamLimit)
    ));
    assert!(fixture.control_rx.is_empty());
    fixture.inbound(Frame::ack(EPOCH, GENERATION, 1, 2)).await;
    assert!(fixture.session_budget().0 < 32 * 1024);
    let next = fixture.admit_http(5).await;
    assert_eq!(next.base.stream_id, 6);
}

#[tokio::test]
async fn legacy_reserves_active_grants_before_any_responses_arrive() {
    let pool = tunnel_http_bridge::stream::ResponseBudget::MAX_POOL_BYTES;
    let record = tunnel_http_forward::MAX_RECORD_LEN;
    let slots = 1 + (pool - WINDOW) / record;
    let mut fixture = HttpFixture::new(slots).await;
    assert_eq!(fixture.session_budget().0, 0);
    assert!(matches!(
        fixture.start_http(slots).await,
        Ok(super::HttpAdmission::Wait(_))
    ));
    assert!(fixture.control_rx.is_empty());
    let response = response_bytes();
    for id in 1..=slots as u64 {
        let grant = if id == 1 { WINDOW } else { record };
        for (i, part) in response[..grant].chunks(record).enumerate() {
            assert_eq!(fixture.response_data(id, i as u64 + 1, part).await.len(), 1);
        }
    }
    assert_eq!(fixture.session_budget().0, pool);
    assert!(matches!(
        fixture.start_http(slots).await,
        Ok(super::HttpAdmission::Wait(_))
    ));
    assert!(fixture.control_rx.is_empty());
    fixture.reset_and_forget(1, 3).await;
    let next = fixture.admit_http(slots).await;
    assert_eq!(next.base.stream_id, slots as u64 + 1);
}

#[tokio::test]
async fn legacy_wait_can_progress_while_the_other_readers_stay_open() {
    for closing in 1..=3 {
        let mut fixture = HttpFixture::new(0).await;
        fixture.use_legacy_queue(384 * 1024);
        for index in 0..3 {
            let registration = fixture.admit_http(index).await;
            let id = registration.base.stream_id;
            fixture.registrations.push(registration);
            fixture.send_request(id).await;
        }
        let Ok(super::HttpAdmission::Wait(wait)) = fixture.start_http(3).await else {
            panic!("three live grants should exhaust the response pool");
        };
        assert!(fixture.control_rx.is_empty());
        let mut wake = std::pin::pin!(wait.reader_closed());
        assert!(futures_util::poll!(&mut wake).is_pending());
        fixture.reset_and_forget(closing, 1).await;
        assert!(futures_util::poll!(&mut wake).is_ready());
        assert_eq!(fixture.admit_http(3).await.base.stream_id, 4);
        for id in (1..=3).filter(|id| *id != closing) {
            assert!(!fixture.stream(id).closed.is_cancelled());
        }
    }
}

#[tokio::test]
async fn legacy_http_window_wait_finishes_before_a_single_new_open() {
    let mut fixture = HttpFixture::new(0).await;
    let (_handle, waiting) = fixture.waiting_legacy_open().await;
    fixture.registrations[0].base.closed.cancel();
    let command = tokio::time::timeout(StdDuration::from_secs(1), fixture.actor.rx.recv())
        .await
        .unwrap()
        .unwrap();
    fixture.actor.handle(command).await;
    let second = waiting.await.unwrap().unwrap();
    assert_eq!(second.base.stream_id, 2);
    let ControlMessage::Open(open) = fixture.recv_control().await else {
        panic!("expected OPEN");
    };
    assert_eq!(open.initial_receive_window, 8192);
    assert_eq!(open.initial_send_window, 65_536);
    assert!(fixture.control_rx.is_empty());
}

#[tokio::test]
async fn legacy_http_window_wait_cannot_cross_sessions_or_outlive_shutdown() {
    for shutdown in [true, false] {
        let mut fixture = HttpFixture::new(0).await;
        let (handle, waiting) = fixture.waiting_legacy_open().await;
        if shutdown {
            handle.cancel.cancel();
            assert!(matches!(
                waiting.await.unwrap(),
                Err(super::RelayError::Shutdown)
            ));
        } else {
            fixture
                .actor
                .sessions
                .get_mut(&fixture.key.scope())
                .unwrap()
                .key
                .epoch += 1;
            fixture.registrations[0].base.closed.cancel();
            let command = tokio::time::timeout(StdDuration::from_secs(1), fixture.actor.rx.recv())
                .await
                .unwrap()
                .unwrap();
            fixture.actor.handle(command).await;
            assert!(matches!(
                waiting.await.unwrap(),
                Err(super::RelayError::OwnerNotReady)
            ));
        }
        assert!(fixture.control_rx.is_empty());
        assert_eq!(
            fixture.actor.sessions[&fixture.key.scope()].streams.len(),
            1
        );
    }
}

#[tokio::test(start_paused = true)]
async fn legacy_http_window_wait_times_out_without_dispatch() {
    let mut fixture = HttpFixture::new(0).await;
    let (_handle, waiting) = fixture.waiting_legacy_open().await;
    tokio::time::advance(StdDuration::from_secs(1)).await;
    assert!(matches!(
        waiting.await.unwrap(),
        Err(super::RelayError::StreamLimit)
    ));
    assert!(fixture.control_rx.is_empty());
    assert_eq!(
        fixture.actor.sessions[&fixture.key.scope()].streams.len(),
        1
    );
}

#[tokio::test]
async fn split_http_windows_keep_request_credit_and_bound_all_unread_responses() {
    let mut fixture =
        HttpFixture::with_features(64, &[tunnel_protocol::HTTP_WINDOW_SPLIT_FEATURE.to_owned()])
            .await;
    let response = response_bytes();
    let mut reserved = 0;
    let direction = Direction::ConnectorToRelay;
    for id in 1..=64 {
        let connector = &fixture.connectors[id as usize - 1];
        let window = connector.direction(direction).send_credit() as usize;
        assert_eq!(
            connector
                .direction(Direction::RelayToConnector)
                .receive_credit(),
            WINDOW as u64
        );
        let owner = &fixture.stream(id).sequence;
        assert_eq!(owner.direction(direction).receive_credit(), window as u64);
        assert_eq!(
            owner.direction(Direction::RelayToConnector).send_credit(),
            WINDOW as u64
        );
        if id == 1 {
            assert_eq!(window, WINDOW);
        } else if id == 64 {
            assert!(window < WINDOW);
        }
        for (index, chunk) in response[..window].chunks(WINDOW / 2).enumerate() {
            let frames = fixture.response_data(id, index as u64 + 1, chunk).await;
            assert_eq!(frames.len(), 1);
            assert_eq!(frames[0].kind, FrameKind::Ack);
        }
        reserved += window;
    }
    assert!(reserved <= 2_560 * 1024);
    assert_eq!(fixture.session_budget().0, reserved);
    let last = fixture
        .stream(64)
        .sequence
        .direction(direction)
        .receive_credit();
    assert_eq!(fixture.read_chunk(64).await, response[..last as usize]);
    assert_eq!(
        fixture
            .stream(64)
            .sequence
            .direction(direction)
            .receive_credit(),
        last * 2
    );
    assert_eq!(
        fixture
            .stream(1)
            .sequence
            .direction(direction)
            .receive_credit(),
        WINDOW as u64
    );
}

#[tokio::test]
async fn m4_47_exact_saturation_scopes_overload_and_forgets_only_target() {
    let mut fixture = HttpFixture::with_upload_replay().await;
    let response = response_bytes();
    let first = &response[..WINDOW / 2];
    let second = &response[WINDOW / 2..];
    let sibling = SIBLING;
    let target = TARGET;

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
    fixture.retire_uploads().await;
    assert_eq!(
        fixture.session_budget().0,
        0,
        "all teardown charges settled"
    );
}

#[tokio::test]
async fn m4_47_consumer_read_makes_room_for_target_and_sibling() {
    let mut fixture = HttpFixture::with_upload_replay().await;
    let response = response_bytes();
    let first = &response[..WINDOW / 2];
    let second = &response[WINDOW / 2..];
    let sibling = SIBLING;
    let target = TARGET;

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
    fixture.retire_uploads().await;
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
