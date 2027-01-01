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
    RelayActor, RuntimeProfile, SessionIdentity, SessionKey, StreamAdmissionReply,
    runtime::StreamTerminalCause, wire,
};

#[path = "actor_http_open_tests.rs"]
mod reserved_open_tests;
#[path = "actor_response_handoff_tests.rs"]
mod response_handoff_tests;
#[path = "actor_silent_redis_tests.rs"]
mod silent_redis_tests;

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
    allow_body_zstd: bool,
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
        let key = SessionKey::new(SessionIdentity {
            tenant_id,
            device_id,
            session_id: session_id.clone(),
            epoch: EPOCH,
        });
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
            disconnecting: Default::default(),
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
            allow_body_zstd: false,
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

    async fn with_extended_window(window: tunnel_protocol::HttpWindow) -> Self {
        let mut fixture = Self::with_features(0, &[]).await;
        fixture.actor.options.limits.max_queue_bytes =
            tunnel_protocol::HttpWindow::RELAY_QUEUE_BYTES;
        fixture.actor.options.limits.http_window_kib = window;
        let features = vec![
            tunnel_protocol::HTTP_WINDOW_SPLIT_FEATURE.to_owned(),
            window.feature().expect("extended window").to_owned(),
        ];
        let session = fixture
            .actor
            .sessions
            .get_mut(&fixture.key.scope())
            .expect("fixture session");
        session.queue_budget =
            super::QueueBudget::new(tunnel_protocol::HttpWindow::RELAY_QUEUE_BYTES);
        session.http_windows = super::http_stream::HttpWindows::negotiate_configured(
            &session.queue_budget,
            &features,
            window,
        );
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

    async fn command_handle(&mut self) -> super::RelayHandle {
        let mut options = self.actor.options.clone();
        options.shutdown = tokio_util::sync::CancellationToken::new();
        let mut handle = super::RelayHandle::spawn(options, self.actor.catalog.clone());
        let _ = handle.shutdown().await;
        handle.speak_to_for_test(&mut self.actor);
        handle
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
        let handle = self.command_handle().await;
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
                    super::HttpRoute::Forwarded(
                        "second".to_owned(),
                        super::HttpOpening::Ordinary,
                        None,
                    ),
                    true,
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
        self.start_http_request(index, super::HttpOpening::Ordinary)
            .await
    }

    async fn start_http_request(
        &mut self,
        index: usize,
        opening: super::HttpOpening,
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
            (opening == super::HttpOpening::Ordinary).then(|| format!("m4-47-request-{index}")),
            StreamAdmissionReply::Http {
                response: open_tx,
                opening,
                allow_body_zstd: self.allow_body_zstd,
            },
        );
        tokio::time::timeout(StdDuration::from_secs(1), open_rx)
            .await
            .expect("HTTP admission reply timeout")
            .expect("HTTP admission reply")
    }

    async fn admit_http(&mut self, index: usize) -> HttpStreamRegistration {
        self.admit_request(index, super::HttpOpening::Ordinary)
            .await
    }

    async fn admit_request(
        &mut self,
        index: usize,
        opening: super::HttpOpening,
    ) -> HttpStreamRegistration {
        let now = Utc::now();
        let service_id = self.grant(now).service_id;
        let admission = self.start_http_request(index, opening).await;
        let admission = admission.expect("HTTP stream admitted");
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
        *registration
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

    fn fill_data_writer(&self) {
        let session = &self.actor.sessions[&self.key.scope()];
        let sender = session.data_tx().expect("data socket");
        // Uncharged placeholders fill the mailbox independently of the byte budget.
        for _ in 0..sender.capacity() {
            sender.try_send(DataOutbound::Close).expect("fill mailbox");
        }
    }

    async fn maintain_http(&mut self) {
        self.actor
            .after_command_http_maintenance(super::HttpMaintenanceScope::Session(self.key.scope()))
            .await;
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

    async fn send_response_chunk(&mut self, stream_id: u64, sequence: u64, payload: &[u8]) {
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
    }

    async fn response_data(&mut self, stream_id: u64, sequence: u64, payload: &[u8]) -> Vec<Frame> {
        self.send_response_chunk(stream_id, sequence, payload).await;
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

    fn read(&mut self, stream_id: u64) -> oneshot::Receiver<HttpRead> {
        let operation_id = self.registration(stream_id).base.operation_id.clone();
        let (tx, rx) = oneshot::channel();
        self.actor
            .read_http_stream(&self.key, stream_id, &operation_id, tx);
        rx
    }

    async fn take_chunk(&mut self, stream_id: u64) -> Vec<u8> {
        let read = tokio::time::timeout(StdDuration::from_secs(2), self.read(stream_id))
            .await
            .expect("reader blocked")
            .expect("HTTP read reply");
        let HttpRead::Data(bytes) = read else {
            panic!("expected a buffered HTTP chunk");
        };
        bytes
    }

    async fn read_chunk(&mut self, stream_id: u64) -> Vec<u8> {
        let prior = self
            .stream(stream_id)
            .sequence
            .direction(Direction::ConnectorToRelay)
            .receive_credit();
        let bytes = self.take_chunk(stream_id).await;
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

    async fn write_request(&mut self, stream_id: u64) {
        let operation_id = self.registration(stream_id).base.operation_id.clone();
        let (tx, rx) = oneshot::channel();
        self.actor.write_echo_stream(
            self.key.clone(),
            stream_id,
            operation_id,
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
    }

    async fn send_request(&mut self, stream_id: u64) {
        self.write_request(stream_id).await;
        let operation_id = self.registration(stream_id).base.operation_id.clone();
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
            Some(RequestEvent::Body(_) | RequestEvent::BodyZstd(_)) => {
                panic!("zero-length GET has no BODY")
            }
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
                Some(ResponseEvent::BodyZstd(_)) => panic!("compression is off"),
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
            carrier: fixture.carrier.clone().into(),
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
            carrier: fixture.carrier.clone().into(),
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
        let mut wake = std::pin::pin!(wait.capacity_available());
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
    fixture
        .actor
        .sessions
        .get_mut(&fixture.key.scope())
        .unwrap()
        .http_body_zstd = true;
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
    // The forwarded request's permission outlived the wait.
    assert!(second.body_zstd);
    assert_eq!(open.metadata[tunnel_protocol::HTTP_BODY_ZSTD_KEY], "v1");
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
            let session = fixture
                .actor
                .sessions
                .get_mut(&fixture.key.scope())
                .unwrap();
            std::sync::Arc::make_mut(&mut session.key).epoch += 1;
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

/// Keep all 64 responses in flight while both the writer mailbox and then
/// the byte budget refuse ACKs and credit updates (M6-C455).
#[tokio::test]
async fn synchronized_http_responses_repay_credit_once_after_queue_pressure() {
    use tunnel_protocol::{HttpWindow, MAX_PAYLOAD_LEN};

    for window in [HttpWindow::Standard, HttpWindow::KiB512, HttpWindow::MiB1] {
        let mut fixture = if window.is_standard() {
            HttpFixture::with_features(0, &[tunnel_protocol::HTTP_WINDOW_SPLIT_FEATURE.to_owned()])
                .await
        } else {
            HttpFixture::with_extended_window(window).await
        };
        let mut grants = Vec::new();
        let direction = Direction::ConnectorToRelay;
        for index in 0..64 {
            let registration = fixture.admit_http(index).await;
            let id = registration.base.stream_id;
            fixture.registrations.push(registration);
            fixture.send_request(id).await;
            let grant = fixture.connectors[index].direction(direction).send_credit() as usize;
            grants.push((id, grant));
        }
        assert_eq!(grants[0].1, window.bytes());
        assert!(grants[63].1 < window.bytes());
        let scope = fixture.key.scope();
        let session = &fixture.actor.sessions[&scope];
        let budget = session.queue_budget.clone();
        fixture.fill_data_writer();
        let mut response = response_bytes();
        encode_body(&vec![0x5a; window.bytes()], &mut response);
        for &(id, grant) in &grants {
            for (i, bytes) in response[..grant].chunks(MAX_PAYLOAD_LEN).enumerate() {
                fixture.send_response_chunk(id, i as u64 + 1, bytes).await;
            }
        }
        assert_eq!(
            budget.used(),
            grants.iter().map(|(_, bytes)| bytes).sum::<usize>()
        );
        for &(id, grant) in &grants {
            for chunk in response[..grant].chunks(MAX_PAYLOAD_LEN) {
                assert!(fixture.take_chunk(id).await == chunk);
            }
        }
        assert_eq!(budget.used(), 0);
        assert!(fixture.drain_data().is_empty());
        assert!(budget.reserve_control(budget.limit()));
        fixture.actor.retry_owed_acks(&fixture.key);
        fixture.actor.redrive_owed_http_credit(&fixture.key);
        assert!(fixture.drain_data().is_empty());
        assert_eq!(fixture.actor.sessions[&scope].owed_acks.len(), grants.len());
        for &(id, grant) in &grants {
            let http = fixture.stream(id).http.as_ref().expect("HTTP stream");
            assert_eq!(http.credit_owed(), grant as u64);
        }

        budget.release(budget.limit());
        fixture.actor.retry_owed_acks(&fixture.key);
        fixture.actor.redrive_owed_http_credit(&fixture.key);
        let frames = fixture.drain_data();
        assert_eq!(frames.len(), grants.len() * 2);
        for frame in frames {
            fixture.connectors[frame.stream_id as usize - 1]
                .receive_frame(Direction::RelayToConnector, &frame)
                .expect("apply cumulative ACK or credit");
        }
        for (id, grant) in grants {
            let sender = fixture.connectors[id as usize - 1].direction(direction);
            assert_eq!(sender.replay_len(), 0);
            assert_eq!(sender.send_credit(), 2 * grant as u64);
            assert_eq!(
                fixture
                    .stream(id)
                    .http
                    .as_ref()
                    .expect("HTTP stream")
                    .credit_owed(),
                0
            );
        }
        assert!(fixture.actor.sessions[&scope].owed_acks.is_empty());
        assert_eq!(budget.used(), 0);
    }
}

#[tokio::test]
async fn a_waiting_http_read_gets_the_chunk_and_its_credit_follows_the_ack() {
    let mut f = HttpFixture::new(1).await;
    let mut read = f.read(1);
    let (tx, mut unrelated) = oneshot::channel();
    f.actor.read_http_stream(&f.key, 1, "wrong-operation", tx);
    assert_eq!(unrelated.try_recv(), Ok(HttpRead::Closed));
    let response = response_bytes();
    let (first, second) = response.split_at(tunnel_protocol::MAX_PAYLOAD_LEN);
    let controls = f.response_data(1, 1, first).await;
    assert_eq!(read.try_recv(), Ok(HttpRead::Data(first.to_vec())));
    assert!(matches!(
        controls.as_slice(),
        [ack, credit] if ack.kind == FrameKind::Ack && credit.kind == FrameKind::WindowUpdate
    ));
    assert_eq!(f.session_budget().0, 0);

    // With no reader waiting it stays charged, and its credit is kept back.
    let controls = f.response_data(1, 2, second).await;
    assert!(matches!(controls.as_slice(),[frame] if frame.kind == FrameKind::Ack));
    assert_eq!(f.session_budget().0, second.len());
    assert_eq!(f.read_chunk(1).await, second);

    let mut fin = f.read(1);
    f.inbound(Frame::fin(EPOCH, GENERATION, 1, 3, 2)).await;
    assert_eq!(fin.try_recv(), Ok(HttpRead::Fin));
    assert!(
        f.drain_data()
            .iter()
            .all(|frame| frame.kind == FrameKind::Ack)
    );
    assert_eq!(f.session_budget().0, 0);
}

#[tokio::test]
async fn parked_http_read_cancellation_keeps_the_chunk_charged_until_consumed() {
    let mut f = HttpFixture::new(1).await;
    drop(f.read(1));
    let chunk = &response_bytes()[..tunnel_protocol::MAX_PAYLOAD_LEN];
    let controls = f.response_data(1, 1, chunk).await;
    assert!(matches!(controls.as_slice(),[frame] if frame.kind == FrameKind::Ack));
    assert_eq!(f.session_budget().0, chunk.len());
    assert_eq!(f.read_chunk(1).await, chunk);
    assert_eq!(f.session_budget().0, 0);
}

#[tokio::test]
async fn parked_http_read_waits_for_a_gap_and_a_reset_in_the_batch_wins() {
    for first in [
        Frame::data(EPOCH, GENERATION, 1, 1, 2, vec![5; 32]),
        Frame::fin(EPOCH, GENERATION, 1, 1, 2),
    ] {
        let mut f = HttpFixture::new(1).await;
        let mut read = f.read(1);
        let reason = reset_reason::ADAPTER_FAILURE;
        f.inbound(Frame::reset(EPOCH, GENERATION, 1, 2, 2, reason))
            .await;
        assert!(matches!(
            read.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        f.inbound(first).await;
        assert_eq!(read.try_recv(), Ok(HttpRead::Reset(reason)));
        assert!(
            !f.drain_data()
                .iter()
                .any(|frame| frame.kind == FrameKind::WindowUpdate)
        );
        assert!(f.drain_control().iter().any(|message| {
            matches!(message, ControlMessage::StreamForget(forget) if forget.stream_id == 1)
        }));
        assert!(!f.actor.sessions[&f.key.scope()].streams.contains_key(&1));
        assert_eq!(f.session_budget().0, 0);
    }
}

#[tokio::test]
async fn parked_http_read_owes_credit_behind_a_full_writer_ack() {
    let mut f = HttpFixture::new(1).await;
    let mut read = f.read(1);
    f.fill_data_writer();
    let chunk = &response_bytes()[..tunnel_protocol::MAX_PAYLOAD_LEN];
    f.send_response_chunk(1, 1, chunk).await;
    assert_eq!(read.try_recv(), Ok(HttpRead::Data(chunk.to_vec())));
    assert_eq!(
        f.stream(1).http.as_ref().unwrap().credit_owed(),
        chunk.len() as u64
    );
    assert!(f.drain_data().is_empty());
    f.maintain_http().await;
    f.maintain_http().await;
    assert_eq!(
        f.drain_data()
            .iter()
            .map(|frame| frame.kind)
            .collect::<Vec<_>>(),
        [FrameKind::Ack, FrameKind::WindowUpdate]
    );
    assert_eq!(f.stream(1).http.as_ref().unwrap().credit_owed(), 0);
    assert_eq!(f.session_budget().0, 0);
}

#[tokio::test]
async fn a_fresh_read_leaves_the_only_writer_slot_for_an_owed_ack() {
    let mut f = HttpFixture::new(1).await;
    let chunk = &response_bytes()[..tunnel_protocol::MAX_PAYLOAD_LEN];
    f.fill_data_writer();
    f.send_response_chunk(1, 1, chunk).await;
    assert!(!f.actor.sessions[&f.key.scope()].owed_acks.is_empty());
    assert!(matches!(f.data_rx.try_recv(), Ok(DataOutbound::Close)));
    assert_eq!(f.take_chunk(1).await, chunk);
    f.maintain_http().await;
    assert!(matches!(f.drain_data().as_slice(), [frame] if frame.kind == FrameKind::Ack));
    assert_eq!(
        f.stream(1).http.as_ref().unwrap().credit_owed(),
        chunk.len() as u64
    );
    f.maintain_http().await;
    assert!(
        matches!(f.drain_data().as_slice(), [frame] if frame.kind == FrameKind::WindowUpdate && frame.window == (WINDOW+chunk.len()) as u64)
    );
    assert_eq!(f.session_budget().0, 0);
}

#[tokio::test]
async fn deferred_http_credit_is_cumulative_and_resumes_before_the_tick() {
    let mut fixture = HttpFixture::new(1).await;
    let response = response_bytes();
    let direction = Direction::ConnectorToRelay;
    let initial = fixture.connectors[0].direction(direction).send_credit();
    assert_eq!(initial, response.len() as u64);
    for (index, chunk) in response
        .chunks(tunnel_protocol::MAX_PAYLOAD_LEN)
        .enumerate()
    {
        fixture.response_data(1, index as u64 + 1, chunk).await;
    }
    fixture.fill_data_writer();
    for chunk in response.chunks(tunnel_protocol::MAX_PAYLOAD_LEN) {
        assert_eq!(fixture.take_chunk(1).await, chunk);
    }
    assert!(fixture.drain_data().is_empty());
    let budget = fixture.actor.sessions[&fixture.key.scope()]
        .queue_budget
        .clone();
    assert!(budget.reserve_control(budget.limit()));
    fixture.maintain_http().await;
    assert!(fixture.drain_data().is_empty());
    assert_eq!(
        fixture.stream(1).http.as_ref().unwrap().credit_owed(),
        initial
    );
    assert_eq!(
        fixture.actor.sessions[&fixture.key.scope()].http_credit_waiting,
        [1]
    );
    assert_eq!(fixture.actor.snapshot().http_delayed_credit_bytes, [0; 3]);
    budget.release(budget.limit());

    // No new response byte can arrive until the exit gets this credit.
    fixture.maintain_http().await;
    let frames = fixture.drain_data();
    assert_eq!(
        frames.len(),
        1,
        "repay both reads without a maintenance tick"
    );
    assert_eq!(frames[0].kind, FrameKind::WindowUpdate);
    assert_eq!(frames[0].window, 2 * initial);
    fixture.connectors[0]
        .receive_frame(Direction::RelayToConnector, &frames[0])
        .expect("the peer accepts exactly the consumed bytes");
    fixture.maintain_http().await;
    fixture.actor.redrive_owed_http_credit(&fixture.key);
    assert!(fixture.drain_data().is_empty());
    assert_eq!(budget.used(), 0);
    assert_eq!(
        fixture.actor.snapshot().http_delayed_credit_bytes,
        [0, initial, 0]
    );
}

#[tokio::test]
async fn deferred_http_credit_counts_only_the_delayed_part_of_a_later_read() {
    let mut fixture = HttpFixture::new(1).await;
    let response = response_bytes();
    let (first, second) = response.split_at(tunnel_protocol::MAX_PAYLOAD_LEN);
    fixture.response_data(1, 1, first).await;
    fixture.response_data(1, 2, second).await;
    fixture.fill_data_writer();
    assert_eq!(fixture.take_chunk(1).await, first);
    assert!(fixture.drain_data().is_empty());
    assert_eq!(fixture.take_chunk(1).await, second);
    let frames = fixture.drain_data();
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].window, 2 * response.len() as u64);
    fixture.maintain_http().await;
    assert!(fixture.drain_data().is_empty());
    fixture
        .actor
        .reissue_receive_credit_after_recovery(&fixture.key);
    let repeated = fixture.drain_data();
    assert_eq!(repeated.len(), 1);
    assert_eq!(repeated[0].window, frames[0].window);
    assert_eq!(
        fixture.actor.snapshot().http_delayed_credit_bytes,
        [first.len() as u64, 0, 0]
    );
    assert_eq!(fixture.session_budget().0, 0);
}

#[tokio::test]
async fn deferred_http_credit_cannot_take_the_slot_for_an_ack_or_request_fin() {
    for early_read in [true, false] {
        let mut fixture =
            HttpFixture::with_extended_window(tunnel_protocol::HttpWindow::MiB1).await;
        for index in 0..2 {
            let registration = fixture.admit_http(index).await;
            fixture.registrations.push(registration);
        }
        fixture.send_request(1).await;
        fixture.write_request(2).await;
        let data = fixture.drain_data();
        assert_eq!(data.len(), 1);
        let direction = Direction::RelayToConnector;
        fixture.connectors[1]
            .receive_frame(direction, &data[0])
            .unwrap();
        let operation = fixture.registration(2).base.operation_id.clone();

        fixture.fill_data_writer();
        let response = response_bytes();
        let chunk = &response[..tunnel_protocol::MAX_PAYLOAD_LEN];
        fixture.send_response_chunk(1, 1, chunk).await;
        if early_read {
            assert_eq!(fixture.take_chunk(1).await, chunk);
        }
        assert!(
            !fixture
                .actor
                .finish_http_stream(&fixture.key, 2, &operation)
        );
        // Two different streams compete for each newly available slot. Delaying
        // the request FIN keeps a reservation even after the exit finishes.
        for opportunity in 0..2 {
            assert!(matches!(
                fixture.data_rx.try_recv(),
                Ok(DataOutbound::Close)
            ));
            if !early_read && opportunity == 1 {
                // The caller can consume another chunk in the turn where
                // the outstanding terminal first has room on the writer.
                assert_eq!(fixture.take_chunk(1).await, chunk);
            }
            fixture.maintain_http().await;
        }
        let frames = fixture.drain_data();
        assert_eq!(
            frames
                .iter()
                .map(|f| (f.stream_id, f.kind))
                .collect::<Vec<_>>(),
            [(1, FrameKind::Ack), (2, FrameKind::Fin)]
        );
        for frame in &frames {
            fixture.connectors[frame.stream_id as usize - 1]
                .receive_frame(direction, frame)
                .unwrap();
        }
        assert!(!fixture.stream(2).terminal_fin_failure);
        fixture.maintain_http().await;
        let frames = fixture.drain_data();
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].kind, FrameKind::WindowUpdate);
        assert_eq!(frames[0].stream_id, 1);
        assert_eq!(frames[0].window, 1024 * 1024 + chunk.len() as u64);
        fixture.connectors[0]
            .receive_frame(direction, &frames[0])
            .unwrap();
        fixture.inbound(Frame::ack(EPOCH, GENERATION, 2, 2)).await;
        fixture.maintain_http().await;
        assert!(fixture.drain_data().is_empty());
        assert_eq!(fixture.session_budget().0, 0);
    }
}

#[tokio::test]
async fn deferred_http_credit_follows_refusal_order_across_bounded_turns() {
    let mut fixture = HttpFixture::new(12).await;
    let response = response_bytes();
    let chunk = &response[..tunnel_protocol::MAX_PAYLOAD_LEN];
    let order = [7, 4, 3, 9, 1, 10, 11, 2, 12, 5, 6, 8];
    for &id in &order {
        fixture.response_data(id, 1, chunk).await;
    }
    fixture.fill_data_writer();
    for &id in &order {
        assert_eq!(fixture.take_chunk(id).await, chunk);
    }
    assert!(fixture.drain_data().is_empty());
    let mut other = fixture.key.scope();
    other.tenant_id = Uuid::from_u128(0x4_4799);
    fixture
        .actor
        .after_command_http_maintenance(super::HttpMaintenanceScope::Session(other))
        .await;
    assert!(fixture.drain_data().is_empty());

    // Even though the mailbox now has room for all 12, a turn has a limit.
    for batch in order.chunks(8) {
        fixture.maintain_http().await;
        let frames = fixture.drain_data();
        assert_eq!(
            frames
                .iter()
                .map(|frame| frame.stream_id)
                .collect::<Vec<_>>(),
            batch
        );
        for frame in &frames {
            assert_eq!(frame.kind, FrameKind::WindowUpdate);
            // Additional streams on a legacy exit have a smaller OPEN grant.
            let peer = &mut fixture.connectors[frame.stream_id as usize - 1];
            let grant = peer.direction(Direction::ConnectorToRelay).send_credit();
            assert_eq!(frame.window, grant + chunk.len() as u64);
            peer.receive_frame(Direction::RelayToConnector, frame)
                .unwrap();
        }
    }
    fixture.maintain_http().await;
    fixture.actor.redrive_owed_http_credit(&fixture.key);
    assert!(fixture.drain_data().is_empty());
    assert_eq!(fixture.session_budget().0, 0);
}

#[tokio::test]
async fn deferred_http_credit_stays_frozen_and_skips_forgotten_or_already_paid_streams() {
    use tunnel_protocol::{rotation::RecoveryReason, rotation_control::RotationAttemptIdentity};

    let mut fixture = HttpFixture::new(2).await;
    let scope = fixture.key.scope();
    let response = response_bytes();
    let chunk = &response[..tunnel_protocol::MAX_PAYLOAD_LEN];
    for id in 1..=2 {
        fixture.response_data(id, 1, chunk).await;
    }
    fixture.fill_data_writer();
    for id in 1..=2 {
        assert_eq!(fixture.take_chunk(id).await, chunk);
    }
    assert!(fixture.drain_data().is_empty());
    fixture.reset_and_forget(1, 2).await;
    assert_eq!(fixture.actor.sessions[&scope].http_credit_waiting, [2]);

    let attempt = RotationAttemptIdentity::new(
        fixture.key.session_id.clone(),
        fixture.key.epoch,
        "credit-test-owner",
        "credit-test-recovery",
        GENERATION,
        GENERATION + 1,
        fixture.carrier.connection_id.clone(),
        "credit-test-successor",
    );
    let mut rotation = super::stream_identity_tests::test_rotation_runtime(0, attempt.clone(), 100);
    rotation
        .state
        .transport_lost(&attempt, 1, RecoveryReason::ControlLost)
        .expect("enter recovery");
    fixture.actor.sessions.get_mut(&scope).unwrap().rotation = Some(rotation);
    fixture.maintain_http().await;
    assert!(fixture.drain_data().is_empty());
    assert_eq!(
        fixture.stream(2).http.as_ref().unwrap().credit_owed(),
        chunk.len() as u64
    );

    // The ordinary retry can settle the cumulative limit before this queue runs.
    fixture.actor.sessions.get_mut(&scope).unwrap().rotation = None;
    fixture.actor.redrive_owed_http_credit(&fixture.key);
    let frames = fixture.drain_data();
    assert_eq!(frames.len(), 1);
    assert_eq!(
        (frames[0].stream_id, frames[0].kind),
        (2, FrameKind::WindowUpdate)
    );
    fixture.maintain_http().await;
    assert!(fixture.drain_data().is_empty());
    assert!(
        fixture.actor.sessions[&scope]
            .http_credit_waiting
            .is_empty()
    );
    assert_eq!(
        fixture.actor.snapshot().http_delayed_credit_bytes,
        [0, 0, chunk.len() as u64]
    );
    assert_eq!(fixture.session_budget().0, 0);
}

#[tokio::test]
async fn deferred_http_credit_later_read_returns_to_the_back_on_a_new_refusal() {
    let mut fixture = HttpFixture::with_extended_window(tunnel_protocol::HttpWindow::MiB1).await;
    for index in 0..2 {
        let registration = fixture.admit_http(index).await;
        fixture.registrations.push(registration);
        fixture.send_request(index as u64 + 1).await;
    }
    let response = response_bytes();
    let chunk = &response[..tunnel_protocol::MAX_PAYLOAD_LEN];
    for seq in 1..=3 {
        fixture.response_data(1, seq, chunk).await;
    }
    fixture.response_data(2, 1, chunk).await;
    fixture.fill_data_writer();
    for id in 1..=2 {
        assert_eq!(fixture.take_chunk(id).await, chunk);
    }
    assert!(fixture.drain_data().is_empty());
    // A later read pays stream 1 before the early retry runs. Its next
    // refusal is newer than stream 2's still-outstanding update.
    assert_eq!(fixture.take_chunk(1).await, chunk);
    assert_eq!(fixture.drain_data().len(), 1);
    fixture.fill_data_writer();
    assert_eq!(fixture.take_chunk(1).await, chunk);
    assert!(fixture.drain_data().is_empty());
    fixture.maintain_http().await;
    let frames = fixture.drain_data();
    assert_eq!(
        frames.iter().map(|f| f.stream_id).collect::<Vec<_>>(),
        [2, 1]
    );
    assert_eq!(frames[0].window, 1024 * 1024 + chunk.len() as u64);
    assert_eq!(frames[1].window, 1024 * 1024 + 3 * chunk.len() as u64);
    assert_eq!(fixture.session_budget().0, 0);
}

#[tokio::test]
async fn deferred_http_credit_reissues_an_unchanged_limit_before_the_next_tick() {
    let mut fixture = HttpFixture::new(2).await;
    fixture.fill_data_writer();
    fixture
        .actor
        .reissue_receive_credit_after_recovery(&fixture.key);
    assert!(fixture.drain_data().is_empty());
    fixture.maintain_http().await;
    let frames = fixture.drain_data();
    assert_eq!(frames.len(), 2);
    for frame in &frames {
        let peer = &mut fixture.connectors[frame.stream_id as usize - 1];
        assert_eq!(frame.kind, FrameKind::WindowUpdate);
        assert_eq!(
            frame.window,
            peer.direction(Direction::ConnectorToRelay).send_credit()
        );
        peer.receive_frame(Direction::RelayToConnector, frame)
            .unwrap();
        assert!(!fixture.stream(frame.stream_id).credit_reissue_pending);
    }
    fixture.actor.redrive_owed_http_credit(&fixture.key);
    assert!(fixture.drain_data().is_empty());
    assert_eq!(fixture.actor.snapshot().http_delayed_credit_bytes, [0; 3]);
    assert_eq!(fixture.session_budget().0, 0);
}

/// Drive the handle and actor independently. Cancelling before the actor
/// receives the command needs no OPEN. After it sends its reply, the caller
/// must return the exact stream through the reserved cleanup lane.
#[tokio::test]
async fn cancelled_stream_admissions_survive_a_full_command_queue() {
    for operation in [
        crate::HTTP_FORWARD_OPERATION,
        crate::FS_SESSION_OPERATION,
        crate::ECHO_OPERATION,
    ] {
        for delivered in [false, true] {
            let mut fixture = HttpFixture::new(1).await;
            let handle = fixture.command_handle().await;
            let mut grant = fixture.grant(Utc::now());
            grant.permissions.operations = BTreeSet::from([operation.to_owned()]);
            let consumer = AuthenticatedConsumer {
                tenant_id: grant.tenant_id,
                principal_id: grant.principal_id,
            };
            let (device, service, expires) = (grant.device_id, grant.service_id, grant.valid_until);
            let mut open = Box::pin(async {
                match operation {
                    crate::ECHO_OPERATION => handle
                        .open_echo_stream(consumer, device, service, grant, expires)
                        .await
                        .map(drop),
                    crate::FS_SESSION_OPERATION => handle
                        .open_fs_stream(
                            consumer,
                            device,
                            service,
                            grant,
                            expires,
                            None,
                            "read".into(),
                        )
                        .await
                        .map(drop),
                    _ => handle
                        .open_http_stream(
                            consumer,
                            device,
                            service,
                            grant,
                            expires,
                            super::HttpRoute::Local(super::HttpOpening::Ordinary),
                            false,
                        )
                        .await
                        .map(drop),
                }
            });
            assert!(futures_util::poll!(open.as_mut()).is_pending());
            let command = fixture.actor.rx.try_recv().expect("queued admission");
            if !delivered {
                drop(open);
                fixture.actor.handle(command).await;
                assert!(fixture.control_rx.is_empty());
                assert!(fixture.actor.terminal_cleanup_rx.is_empty());
                assert_eq!(
                    fixture.actor.sessions[&fixture.key.scope()].next_stream_id,
                    2
                );
                continue;
            }

            fixture.actor.handle(command).await;
            let ControlMessage::Open(sent) = fixture.recv_control().await else {
                panic!("expected an OPEN");
            };
            assert_eq!(sent.stream_id, 2);
            let _other_places: Vec<_> =
                std::iter::from_fn(|| handle.terminal_cleanup.place()).collect();
            while handle.tx.try_send(super::Command::Tick).is_ok() {}
            assert_eq!(handle.tx.capacity(), 0);
            drop(open);
            assert_eq!(fixture.actor.terminal_cleanup_rx.len(), 1);
            assert!(!fixture.actor.drain_terminal_cleanup().await);
            assert!(fixture.stream(2).closed.is_cancelled());
            assert!(fixture.stream(2).admission.registration_dropped());
            assert!(!fixture.stream(1).closed.is_cancelled());
            assert!(
                fixture.drain_data().is_empty(),
                "the exit has not accepted it yet"
            );

            fixture
                .actor
                .inbound_control(
                    fixture.key.clone(),
                    ControlMessage::Opened(Opened::new(
                        "late-opened",
                        sent.message_id,
                        fixture.key.session_id.clone(),
                        EPOCH,
                        sent.stream_id,
                        sent.operation_id,
                        sent.initial_receive_window,
                        sent.initial_send_window,
                    )),
                )
                .await;
            let frames = fixture.drain_data();
            assert_eq!(frames.len(), 1);
            let expected = if operation == crate::ECHO_OPERATION {
                FrameKind::Fin
            } else {
                FrameKind::Reset
            };
            assert_eq!((frames[0].stream_id, frames[0].kind), (2, expected));
            assert!(!fixture.stream(1).closed.is_cancelled());
        }
    }
}

#[tokio::test]
async fn forwarded_admission_keeps_the_peer_edge_until_the_handler_can_take_it() {
    for cancelled in [false, true] {
        let mut fixture = HttpFixture::new(0).await;
        let handle = fixture.command_handle().await;
        let mut grant = fixture.grant(Utc::now());
        grant.permissions.operations = BTreeSet::from([crate::ECHO_OPERATION.to_owned()]);
        let consumer = AuthenticatedConsumer {
            tenant_id: grant.tenant_id,
            principal_id: grant.principal_id,
        };
        let expires = grant.valid_until;
        let token = tokio_util::sync::CancellationToken::new();
        let admission = super::PeerAdmissionCancellation::from_token_with_deadline(
            token.clone(),
            std::time::Instant::now() + StdDuration::from_secs(60),
        );
        let mut open = Box::pin(handle.open_forwarded_echo_stream(
            consumer,
            grant.device_id,
            grant.service_id,
            grant,
            expires,
            ("forwarded-before-guard".into(), Some(admission)),
        ));
        assert!(futures_util::poll!(open.as_mut()).is_pending());
        let command = fixture.actor.rx.try_recv().expect("forwarded OPEN");
        fixture.actor.handle(command).await;
        let ControlMessage::Open(sent) = fixture.recv_control().await else {
            panic!("expected an OPEN");
        };
        // The connector confirms this stream while the handler has not
        // polled its successful admission reply yet.
        fixture
            .actor
            .inbound_control(
                fixture.key.clone(),
                ControlMessage::Opened(Opened::new(
                    "forwarded-opened",
                    sent.message_id,
                    fixture.key.session_id.clone(),
                    EPOCH,
                    sent.stream_id,
                    sent.operation_id,
                    sent.initial_receive_window,
                    sent.initial_send_window,
                )),
            )
            .await;
        fixture
            .actor
            .session_mut(&fixture.key)
            .unwrap()
            .streams
            .get_mut(&sent.stream_id)
            .unwrap()
            .authorized_until = Some(std::time::Instant::now() + StdDuration::from_secs(60));
        while handle.tx.try_send(super::Command::Tick).is_ok() {}
        if cancelled {
            token.cancel();
        }
        drop(open);
        let cleanup = fixture
            .actor
            .terminal_cleanup_rx
            .try_recv()
            .expect("reserved cleanup");
        let expected = if cancelled {
            super::PeerAdmissionAtClose::Cancelled
        } else {
            super::PeerAdmissionAtClose::LiveOrLocal
        };
        assert!(matches!(&cleanup, super::TerminalCleanup::EchoStream {
            cause: None, peer_admission, ..
        } if *peer_admission == expected));
        fixture.actor.handle_terminal_cleanup(cleanup).await;
        assert_eq!(
            fixture.stream(sent.stream_id).clean_close.offered(),
            !cancelled
        );
        let frames = fixture.drain_data();
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].kind, FrameKind::Fin);
    }
}

#[tokio::test]
async fn unread_forwarded_http_admission_preserves_typed_peer_expiry() {
    for wait in [false, true] {
        check_unread_forwarded_admission(crate::HTTP_FORWARD_OPERATION, wait).await;
    }
}

#[tokio::test]
async fn unread_forwarded_fs_admission_preserves_typed_peer_expiry() {
    check_unread_forwarded_admission(crate::FS_SESSION_OPERATION, false).await;
}

async fn forwarded_admission(
    handle: super::RelayHandle,
    mut grant: GrantSnapshot,
    operation: &'static str,
    admission: super::PeerAdmissionCancellation,
) -> Result<(), super::RelayError> {
    grant.permissions.operations = BTreeSet::from([operation.to_owned()]);
    let expires = grant.valid_until;
    let consumer = AuthenticatedConsumer {
        tenant_id: grant.tenant_id,
        principal_id: grant.principal_id,
    };
    let (device, service) = (grant.device_id, grant.service_id);
    let peer = ("forwarded-before-guard".to_owned(), Some(admission));
    match operation {
        crate::FS_SESSION_OPERATION => handle
            .open_fs_stream(
                consumer,
                device,
                service,
                grant,
                expires,
                Some(peer),
                "read".into(),
            )
            .await
            .map(drop),
        crate::ECHO_OPERATION => handle
            .open_forwarded_echo_stream(consumer, device, service, grant, expires, peer)
            .await
            .map(drop),
        _ => handle
            .open_http_stream(
                consumer,
                device,
                service,
                grant,
                expires,
                super::HttpRoute::Forwarded(peer.0, super::HttpOpening::Ordinary, peer.1),
                false,
            )
            .await
            .map(drop),
    }
}

async fn confirm_forwarded_admission(fixture: &mut HttpFixture, sent: tunnel_protocol::Open) {
    fixture
        .actor
        .inbound_control(
            fixture.key.clone(),
            ControlMessage::Opened(Opened::new(
                "forwarded-request-opened",
                sent.message_id,
                fixture.key.session_id.clone(),
                EPOCH,
                sent.stream_id,
                sent.operation_id,
                sent.initial_receive_window,
                sent.initial_send_window,
            )),
        )
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn failed_forwarded_admission_delivery_attributes_expiry_before_opened() {
    check_failed_forwarded_delivery(false).await;
}

#[tokio::test(flavor = "current_thread")]
async fn failed_forwarded_delivery_after_a_rotation_hold_preserves_expiry() {
    check_failed_forwarded_delivery(true).await;
}

/// Drive the scheduled freeze and both candidate close proofs without
/// sending unrelated rotation controls to the OPEN observer below.
async fn admit_after_rotation_hold(fixture: &mut HttpFixture, command: super::Command) {
    use tunnel_protocol::{
        rotation::{ClosureEvidence, RecoveryReason, RotationPhase, RotationSide},
        rotation_control::{RotationAttemptIdentity, StreamRoster},
    };

    let scope = fixture.key.scope();
    let attempt = RotationAttemptIdentity::new(
        fixture.key.session_id.clone(),
        fixture.key.epoch,
        fixture.actor.sessions[&scope].owner_id(),
        "admission-hold",
        GENERATION,
        GENERATION + 1,
        fixture.carrier.connection_id.clone(),
        "admission-candidate",
    );
    let mut rotation = super::stream_identity_tests::test_rotation_runtime(0, attempt.clone(), 100);
    rotation.state.prepare(attempt.clone(), 0).unwrap();
    rotation.state.candidate_ready(&attempt, 1).unwrap();
    rotation
        .state
        .quiesce(&attempt, StreamRoster::new("empty", vec![]), 2)
        .unwrap();
    let previous = fixture
        .actor
        .sessions
        .get_mut(&scope)
        .unwrap()
        .rotation
        .replace(rotation);
    fixture.actor.handle(command).await;
    assert_eq!(fixture.actor.freeze_hold.snapshot().currently_held, 1);
    assert!(fixture.control_rx.is_empty());
    assert!(fixture.actor.sessions[&scope].streams.is_empty());

    let slot = &mut fixture.actor.sessions.get_mut(&scope).unwrap().rotation;
    let state = &mut slot.as_mut().unwrap().state;
    state
        .abort(&attempt, 3, RecoveryReason::CandidateTransportLost)
        .unwrap();
    for side in [RotationSide::Owner, RotationSide::Connector] {
        state
            .aborted(
                &attempt,
                side,
                ClosureEvidence::closed(attempt.new_connection_id.clone()),
                4,
            )
            .unwrap();
    }
    assert_eq!(state.phase(), RotationPhase::Active);
    *slot = previous;
    fixture
        .actor
        .service_held_scope(&scope, tokio::time::Instant::now());
    let hold = fixture.actor.freeze_hold.snapshot();
    assert_eq!(
        (
            hold.currently_held,
            hold.released_on_abort,
            hold.admitted_after_hold
        ),
        (0, 1, 1)
    );
}

async fn check_failed_forwarded_delivery(held: bool) {
    use crate::membership_runtime::PeerInvalidationReason::{MembershipRevoked, TrustExpired};
    use std::task::{Context, Wake, Waker};

    // Register the actual control receiver's waker. Publishing OPEN drops
    // the request synchronously, after the actor's is_closed check but
    // before its registration send. Neither a sleep nor a test hook races it.
    thread_local! {
        static CANCEL: std::cell::Cell<Option<Box<dyn FnOnce()>>> = const { std::cell::Cell::new(None) };
    }
    struct OnOpen;
    impl Wake for OnOpen {
        fn wake(self: Arc<Self>) {
            if let Some(cancel) = CANCEL.take() {
                cancel();
            }
        }
    }

    for operation in [
        crate::ECHO_OPERATION,
        crate::HTTP_FORWARD_OPERATION,
        crate::FS_SESSION_OPERATION,
    ] {
        for reason in [TrustExpired, MembershipRevoked] {
            let mut fixture = HttpFixture::new(0).await;
            let handle = fixture.command_handle().await;
            let admission = super::PeerAdmissionCancellation::from_token(
                tokio_util::sync::CancellationToken::new(),
            );
            let mut open = Box::pin(forwarded_admission(
                handle.clone(),
                fixture.grant(Utc::now()),
                operation,
                admission.clone(),
            ));
            assert!(futures_util::poll!(open.as_mut()).is_pending());
            let command = fixture.actor.rx.try_recv().expect("queued admission");
            while handle.tx.try_send(super::Command::Tick).is_ok() {}
            CANCEL.set(Some(Box::new(move || {
                let admission = admission.with_reason_for_test(reason);
                admission.token().cancel();
                drop(open);
            })));
            let waker = Waker::from(Arc::new(OnOpen));
            assert!(
                fixture
                    .control_rx
                    .poll_recv(&mut Context::from_waker(&waker))
                    .is_pending()
            );
            if held {
                admit_after_rotation_hold(&mut fixture, command).await;
            } else {
                fixture.actor.handle(command).await;
            }
            assert!(
                CANCEL.take().is_none(),
                "OPEN did not wake the control receiver"
            );
            let ControlMessage::Open(sent) = fixture.recv_control().await else {
                panic!("expected one forwarded OPEN");
            };
            let id = sent.stream_id;
            let expected =
                (reason == TrustExpired).then_some(StreamTerminalCause::PeerMembershipExpired);
            let stream = fixture.stream(id);
            assert!(stream.admission.registration_dropped());
            assert_eq!(stream.admission.deferred_terminal_cause(), expected);
            assert!(fixture.actor.terminal_cleanup_rx.is_empty());
            assert!(fixture.drain_data().is_empty());
            confirm_forwarded_admission(&mut fixture, sent).await;
            let event = fixture
                .actor
                .stream_terminal_events
                .back()
                .expect("terminal evidence");
            assert_eq!((event.stream_id, event.cause), (id, expected));
            assert_eq!(event.request_id.as_deref(), Some("forwarded-before-guard"));
            let terminal = if operation == crate::ECHO_OPERATION {
                FrameKind::Fin
            } else {
                FrameKind::Reset
            };
            assert!(
                matches!(fixture.drain_data().as_slice(), [frame] if frame.kind == terminal && frame.stream_id == id)
            );
            assert!(fixture.actor.terminal_cleanup_rx.is_empty());
        }
    }
}

async fn check_unread_forwarded_admission(operation: &'static str, wait: bool) {
    use crate::membership_runtime::PeerInvalidationReason::{MembershipRevoked, TrustExpired};

    for reason in [None, Some(TrustExpired), Some(MembershipRevoked)] {
        let mut fixture = HttpFixture::new(0).await;
        if wait {
            fixture.use_legacy_queue(256 * 1024);
            let first = fixture.admit_http(0).await;
            fixture.registrations.push(first);
        }
        let handle = fixture.command_handle().await;
        let admission = super::PeerAdmissionCancellation::from_token(
            tokio_util::sync::CancellationToken::new(),
        );
        let mut open = Box::pin(forwarded_admission(
            handle.clone(),
            fixture.grant(Utc::now()),
            operation,
            admission.clone(),
        ));
        assert!(futures_util::poll!(open.as_mut()).is_pending());
        let command = fixture.actor.rx.try_recv().expect("forwarded request");
        fixture.actor.handle(command).await;
        if wait {
            assert!(futures_util::poll!(open.as_mut()).is_pending());
            assert!(fixture.control_rx.is_empty());
            assert!(fixture.actor.terminal_cleanup_rx.is_empty());
            fixture.registrations[0].base.closed.cancel();
            assert!(futures_util::poll!(open.as_mut()).is_pending());
            let retry = fixture
                .actor
                .rx
                .try_recv()
                .expect("same admission after capacity");
            fixture.actor.handle(retry).await;
        }
        let ControlMessage::Open(sent) = fixture.recv_control().await else {
            panic!("expected one forwarded OPEN");
        };
        let id = sent.stream_id;
        confirm_forwarded_admission(&mut fixture, sent).await;
        // The edge is invalidated while the successful reply is still
        // unread. Observe its typed reason even before token cancellation.
        while handle.tx.try_send(super::Command::Tick).is_ok() {}
        if let Some(reason) = reason {
            assert!(!admission.with_reason_for_test(reason).is_cancelled());
        }
        drop(open);
        let cleanup = fixture
            .actor
            .terminal_cleanup_rx
            .try_recv()
            .expect("reserved cleanup");
        let expected =
            (reason == Some(TrustExpired)).then_some(StreamTerminalCause::PeerMembershipExpired);
        let edge = if reason.is_some() {
            super::PeerAdmissionAtClose::Cancelled
        } else {
            super::PeerAdmissionAtClose::LiveOrLocal
        };
        assert!(matches!(&cleanup, super::TerminalCleanup::EchoStream {
            stream_id, cause, peer_admission, ..
        } if *stream_id == id && *cause == expected && *peer_admission == edge));
        fixture.actor.handle_terminal_cleanup(cleanup).await;
        let event = fixture
            .actor
            .stream_terminal_events
            .back()
            .expect("terminal evidence");
        assert_eq!((event.stream_id, event.cause), (id, expected));
        assert_eq!(event.request_id.as_deref(), Some("forwarded-before-guard"));
        assert!(fixture.actor.terminal_cleanup_rx.is_empty());
        assert!(
            matches!(fixture.drain_data().as_slice(), [frame] if frame.kind == FrameKind::Reset && frame.stream_id == id)
        );
    }
}

#[tokio::test]
async fn a_dropped_handler_fences_a_refused_cancel_before_the_next_command() {
    let mut fixture = HttpFixture::new(1).await;
    let handle = fixture.command_handle().await;
    let guard = handle.echo_cleanup_guard(
        fixture.key.clone(),
        1,
        fixture.registration(1).base.operation_id.clone(),
        handle.terminal_cleanup.place(),
        None,
    );
    fixture.fill_data_writer();
    let control = &fixture.actor.sessions[&fixture.key.scope()].control_tx;
    while control.try_send(ControlOutbound::Close).is_ok() {}
    drop(guard);
    assert!(!fixture.actor.drain_terminal_cleanup().await);
    assert!(!fixture.actor.sessions.contains_key(&fixture.key.scope()));
    assert_eq!(fixture.actor.snapshot().http_cancel_refusals, [0, 0, 1, 0]);
    assert_eq!(
        fixture
            .actor
            .session_terminal_events
            .back()
            .map(|event| event.reason),
        Some(super::CANCEL_UNDELIVERABLE)
    );
}

#[tokio::test]
async fn handler_cleanup_preserves_a_refused_adapter_reset_and_its_sibling() {
    for slots in 0..=2 {
        check_refused_adapter_reset(slots).await;
    }
}

async fn check_refused_adapter_reset(slots: usize) {
    let mut fixture = HttpFixture::new(2).await;
    let handle = fixture.command_handle().await;
    let operation = fixture.registration(1).base.operation_id.clone();
    let guard = handle.echo_cleanup_guard(
        fixture.key.clone(),
        1,
        operation.clone(),
        handle.terminal_cleanup.place(),
        None,
    );
    fixture.fill_data_writer();
    let control = &fixture.actor.sessions[&fixture.key.scope()].control_tx;
    while control.try_send(ControlOutbound::Close).is_ok() {}
    let reason = reset_reason::ADAPTER_FAILURE;
    assert!(
        fixture
            .actor
            .reset_http_stream(&fixture.key, 1, &operation, reason)
            .accepted
    );
    assert!(fixture.stream(1).terminal_fin_failure);
    // A generic close reaches the actor before the peer RESET. An extra
    // CANCEL here would be refused and fence both streams.
    drop(guard);
    assert!(!fixture.actor.drain_terminal_cleanup().await);
    assert_eq!(fixture.actor.snapshot().http_cancel_refusals, [0; 4]);
    assert_eq!(
        fixture.stream(1).pending_terminal,
        Some(super::Terminal::Reset(reason))
    );
    assert!(fixture.drain_control().is_empty());
    // With one slot the ACK can be published, but the RESET cannot.
    // The request FIN (2) is already acknowledged in every case.
    for _ in 0..slots {
        assert!(matches!(
            fixture.data_rx.try_recv(),
            Ok(DataOutbound::Close)
        ));
    }
    fixture
        .inbound(Frame::reset(
            EPOCH,
            GENERATION,
            1,
            1,
            2,
            reset_reason::CANCELLED,
        ))
        .await;
    assert!(
        fixture.drain_control().is_empty(),
        "premature FORGET with {slots} slots"
    );
    if slots < 2 {
        assert_eq!(
            fixture.stream(1).pending_terminal,
            Some(super::Terminal::Reset(reason))
        );
    }
    let mut frames = fixture.drain_data();
    fixture.maintain_http().await;
    fixture.maintain_http().await;
    frames.extend(fixture.drain_data());
    let [ack, reset] = frames.as_slice() else {
        panic!("expected only the ACK and pending RESET");
    };
    assert_eq!((ack.kind, ack.ack), (FrameKind::Ack, 1));
    assert_eq!(
        (reset.kind, reset.sequence, reset.ack),
        (FrameKind::Reset, 3, 1)
    );
    assert_eq!(reset.reset_reason().unwrap(), Some(reason));
    assert!(!fixture.stream(1).terminal_fin_failure);
    fixture.inbound(Frame::ack(EPOCH, GENERATION, 1, 2)).await;
    assert!(fixture.drain_control().is_empty());
    fixture.inbound(Frame::ack(EPOCH, GENERATION, 1, 3)).await;
    assert!(matches!(
        fixture.drain_control().as_slice(),
        [ControlMessage::StreamForget(forget)] if forget.stream_id == 1
    ));
    assert!(
        !fixture.actor.sessions[&fixture.key.scope()]
            .streams
            .contains_key(&1)
    );
    let chunk = &response_bytes()[..128];
    assert_eq!(fixture.response_data(2, 1, chunk).await.len(), 1);
    assert_eq!(fixture.read_chunk(2).await, chunk);
}

#[tokio::test]
async fn ordinary_reset_ack_releases_only_its_reason_and_preserves_a_receive_gap() {
    let mut fixture = HttpFixture::new(1).await;
    let operation = fixture.registration(1).base.operation_id.clone();
    let gap = b"still waiting for the first frame";
    fixture
        .inbound(Frame::data(EPOCH, GENERATION, 1, 2, 2, gap.to_vec()))
        .await;
    let _ = fixture.drain_data();
    assert_eq!(fixture.session_budget().0, gap.len());

    assert!(
        fixture
            .actor
            .reset_http_stream(&fixture.key, 1, &operation, reset_reason::CANCELLED,)
            .accepted
    );
    let frames = fixture.drain_data();
    let reset = frames
        .iter()
        .find(|frame| frame.kind == FrameKind::Reset)
        .unwrap();
    assert_eq!((reset.sequence, reset.payload.len()), (3, 2));
    assert_eq!(fixture.stream(1).budget_bytes, gap.len() + 2);
    assert_eq!(fixture.session_budget().0, gap.len() + 2);
    for _ in 0..2 {
        fixture
            .inbound(Frame::ack(EPOCH, GENERATION, 1, reset.sequence))
            .await;
        assert_eq!(fixture.stream(1).budget_bytes, gap.len());
        assert_eq!(fixture.session_budget().0, gap.len());
    }
}

#[tokio::test]
async fn ordinary_reset_needs_only_its_encoded_bytes_in_the_data_lane() {
    let encoded = tunnel_protocol::HEADER_LEN + size_of::<u16>();
    for free in [0, encoded - 1, encoded, encoded + 1, encoded + 2] {
        let mut fixture = HttpFixture::new(1).await;
        let operation = fixture.registration(1).base.operation_id.clone();
        let budget = fixture.actor.sessions[&fixture.key.scope()]
            .queue_budget
            .clone();
        let held = budget.data_limit() - free;
        assert!(budget.reserve_data(held));
        assert!(
            fixture
                .actor
                .reset_http_stream(&fixture.key, 1, &operation, reset_reason::ADAPTER_FAILURE,)
                .accepted
        );
        if free < encoded {
            assert!(fixture.drain_data().is_empty());
            assert_eq!(budget.used(), held, "refusal rolls back both charges");
            assert!(fixture.stream(1).terminal_fin_failure);
            budget.release(held);
            fixture.actor.retry_failed_terminals(&fixture.key);
        } else {
            assert_eq!(budget.used(), held + encoded + 2);
            budget.release(held);
        }
        let frames = fixture.drain_data();
        assert!(
            matches!(frames.as_slice(), [reset] if reset.kind == FrameKind::Reset && reset.sequence == 3)
        );
        assert_eq!(fixture.stream(1).budget_bytes, 2);
        assert_eq!(budget.used(), 2);
        assert!(
            fixture.actor.sessions[&fixture.key.scope()]
                .terminal_fin_failure_deadline
                .is_idle()
        );
        fixture.inbound(Frame::ack(EPOCH, GENERATION, 1, 3)).await;
        assert_eq!(budget.used(), 0);
    }
}

#[tokio::test]
async fn peer_reset_reply_retains_its_own_reason_in_addition_to_the_received_one() {
    let mut fixture = HttpFixture::new(0).await;
    let registration = fixture.admit_http(0).await;
    fixture.registrations.push(registration);
    fixture
        .inbound(Frame::reset(
            EPOCH,
            GENERATION,
            1,
            1,
            0,
            reset_reason::CANCELLED,
        ))
        .await;
    let replies = fixture.drain_data();
    let reply = replies
        .iter()
        .find(|frame| frame.kind == FrameKind::Reset)
        .unwrap();
    assert_eq!(reply.payload.len(), 2);
    assert_eq!(fixture.stream(1).budget_bytes, 4);
    assert_eq!(fixture.session_budget().0, 4);
}

#[tokio::test]
async fn deferred_peer_reset_keeps_its_reserved_capacity_after_the_writer_drains() {
    use super::Terminal;

    for (pending, slots) in [
        None,
        Some(Terminal::Fin),
        Some(Terminal::Reset(reset_reason::ADAPTER_FAILURE)),
    ]
    .into_iter()
    .flat_map(|pending| [(pending, 0), (pending, 2)])
    {
        let mut fixture = HttpFixture::new(0).await;
        let registration = fixture.admit_http(0).await;
        fixture.registrations.push(registration);
        let budget = fixture.actor.sessions[&fixture.key.scope()]
            .queue_budget
            .clone();
        let held = budget.data_limit() - budget.used();
        assert!(budget.reserve_data(held));
        fixture.fill_data_writer();
        let operation = fixture.registration(1).base.operation_id.clone();
        let reason = match pending {
            None => reset_reason::CANCELLED,
            Some(Terminal::Fin) => {
                assert!(
                    !fixture
                        .actor
                        .finish_http_stream(&fixture.key, 1, &operation)
                );
                reset_reason::CANCELLED
            }
            Some(Terminal::Reset(reason)) => {
                assert!(
                    fixture
                        .actor
                        .reset_http_stream(&fixture.key, 1, &operation, reason)
                        .accepted
                );
                reason
            }
        };
        assert_eq!(fixture.stream(1).pending_terminal, pending);
        let deadline = fixture.actor.sessions[&fixture.key.scope()]
            .terminal_fin_failed_at
            .get(&1)
            .map(|first| *first + super::OWNER_FORGET_FAILURE_TIMEOUT);
        assert_eq!(deadline.is_some(), pending.is_some());
        // With exactly two slots, ACK and the immediate RESET fill the
        // writer. The next terminal retry cannot repair a stale deadline.
        for _ in 0..slots {
            assert!(matches!(
                fixture.data_rx.try_recv(),
                Ok(DataOutbound::Close)
            ));
        }
        fixture
            .inbound(Frame::reset(
                EPOCH,
                GENERATION,
                1,
                1,
                0,
                reset_reason::CANCELLED,
            ))
            .await;
        if slots == 0 {
            assert!(fixture.drain_data().is_empty());
            assert!(fixture.stream(1).terminal_fin_failure);
            assert_eq!(
                fixture.stream(1).pending_terminal,
                Some(Terminal::Reset(reason))
            );
            assert_eq!(
                fixture.stream(1).budget_bytes,
                2,
                "only the received reason"
            );
            assert_eq!(budget.used(), budget.data_limit() + 2);
            // The first pass pays the ACK. The second retries the RESET.
            fixture.maintain_http().await;
            fixture.maintain_http().await;
        } else {
            assert_eq!(fixture.data_rx.capacity(), 0);
            fixture.actor.retry_failed_terminals(&fixture.key);
        }
        // No second terminal or stale timeout, even at the old deadline.
        fixture.maintain_http().await;
        let session = &fixture.actor.sessions[&fixture.key.scope()];
        if let Some(deadline) = deadline {
            assert!(!session.terminal_fin_failure_deadline.expired(deadline));
        }
        assert!(session.terminal_fin_failure_deadline.is_idle());
        assert!(session.terminal_fin_failed_at.is_empty());
        let frames = fixture.drain_data();
        assert_eq!(frames.len(), 2);
        assert_eq!((frames[0].kind, frames[0].ack), (FrameKind::Ack, 1));
        let reset = &frames[1];
        assert_eq!(
            (reset.kind, reset.sequence, reset.ack),
            (FrameKind::Reset, 1, 1)
        );
        assert_eq!(reset.reset_reason().unwrap(), Some(reason));
        assert!(fixture.stream(1).pending_terminal.is_none());
        assert!(!fixture.stream(1).terminal_fin_failure);
        assert_eq!(budget.used(), budget.data_limit() + 4);
        fixture.inbound(Frame::ack(EPOCH, GENERATION, 1, 1)).await;
        assert!(matches!(
            fixture.drain_control().as_slice(),
            [ControlMessage::StreamForget(forget)] if forget.stream_id == 1
        ));
        assert!(
            !fixture.actor.sessions[&fixture.key.scope()]
                .streams
                .contains_key(&1)
        );
        assert_eq!(
            budget.used(),
            budget.data_limit(),
            "only sibling DATA remains"
        );
        budget.release(held);
        assert_eq!(budget.used(), 0);
    }
}

#[tokio::test]
async fn dropped_parked_chunks_free_their_charge_but_keep_the_replay_prefix() {
    for peer_reset in [false, true] {
        let mut fixture = HttpFixture::new(0).await;
        let registration = fixture.admit_http(0).await;
        let operation = registration.base.operation_id.clone();
        fixture.registrations.push(registration);
        let mut prefix = pending_upload(1024);
        let tail = prefix.split_off(512);
        let (tx, mut accepted) = oneshot::channel();
        fixture
            .actor
            .write_echo_stream(fixture.key.clone(), 1, operation.clone(), prefix, tx);
        assert!(matches!(accepted.try_recv(), Ok(Ok(_))));
        let sent = fixture.drain_data();
        assert_eq!(sent.len(), 1);
        let replay = sent[0].payload.len();
        assert_eq!(replay, 512);
        assert_eq!(fixture.session_budget().0, replay);

        fixture.fill_data_writer();
        let (tx, mut rx) = oneshot::channel();
        fixture
            .actor
            .write_echo_stream(fixture.key.clone(), 1, operation.clone(), tail, tx);
        assert_eq!(fixture.stream(1).pending_record_bytes, 512);
        assert_eq!(fixture.session_budget().0, replay + 512);
        let mut expected = replay;
        if peer_reset {
            let reset = Frame::reset(EPOCH, GENERATION, 1, 1, 0, reset_reason::CANCELLED);
            expected += reset.payload.len();
            fixture.inbound(reset).await;
        } else {
            assert!(fixture.actor.close_echo_stream(&fixture.key, 1, &operation));
        }
        assert!(matches!(
            rx.try_recv(),
            Ok(Err(super::EchoOutcome::Failure {
                execution: "unknown",
                ..
            }))
        ));
        assert!(fixture.stream(1).pending_records.is_empty());
        assert_eq!(fixture.stream(1).pending_record_bytes, 0);
        let _ = fixture.drain_control();
        let _ = fixture.drain_data();
        assert_eq!(
            fixture
                .stream(1)
                .sequence
                .direction(Direction::RelayToConnector)
                .replay_bytes(),
            replay
        );
        // A received RESET retains its own small protocol payload until
        // retirement. Only the discarded body has left the stream.
        let retained = fixture.stream(1).budget_bytes;
        assert_eq!(retained, expected);
        assert_eq!(fixture.session_budget().0, retained);
        assert!(fixture.actor.close_echo_stream(&fixture.key, 1, &operation));
        assert_eq!(fixture.session_budget().0, retained);
    }
}

#[tokio::test]
async fn deferred_http_credit_orders_ack_and_terminal_before_a_sibling_parked_write() {
    let mut fixture = HttpFixture::with_extended_window(tunnel_protocol::HttpWindow::MiB1).await;
    for index in 0..3 {
        let registration = fixture.admit_http(index).await;
        fixture.registrations.push(registration);
    }
    fixture.send_request(1).await;
    fixture.write_request(2).await;
    let request = fixture.drain_data();
    assert_eq!(request.len(), 1);
    fixture.connectors[1]
        .receive_frame(Direction::RelayToConnector, &request[0])
        .unwrap();
    fixture.fill_data_writer();
    let response = response_bytes();
    let chunk = &response[..tunnel_protocol::MAX_PAYLOAD_LEN];
    fixture.send_response_chunk(1, 1, chunk).await;
    assert_eq!(fixture.take_chunk(1).await, chunk);
    let operation = fixture.registration(2).base.operation_id.clone();
    assert!(
        !fixture
            .actor
            .finish_http_stream(&fixture.key, 2, &operation)
    );
    let (tx, mut reply) = oneshot::channel();
    let sibling = fixture.registration(3).base.operation_id.clone();
    fixture
        .actor
        .write_echo_stream(fixture.key.clone(), 3, sibling.clone(), request_bytes(), tx);
    assert!(fixture.actor.finish_http_stream(&fixture.key, 3, &sibling));
    for _ in 0..3 {
        assert!(matches!(
            fixture.data_rx.try_recv(),
            Ok(DataOutbound::Close)
        ));
        fixture.maintain_http().await;
        assert!(matches!(
            reply.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
    }
    let frames = fixture.drain_data();
    assert_eq!(
        frames
            .iter()
            .map(|f| (f.stream_id, f.kind))
            .collect::<Vec<_>>(),
        [
            (1, FrameKind::Ack),
            (2, FrameKind::Fin),
            (1, FrameKind::WindowUpdate)
        ]
    );
    fixture.maintain_http().await;
    assert!(reply.try_recv().unwrap().is_ok());
    let frames = fixture.drain_data();
    assert_eq!(
        frames
            .iter()
            .map(|f| (f.stream_id, f.kind))
            .collect::<Vec<_>>(),
        [(3, FrameKind::Data), (3, FrameKind::Fin)]
    );
    for id in [2, 3] {
        fixture.inbound(Frame::ack(EPOCH, GENERATION, id, 2)).await;
    }
    assert_eq!(fixture.session_budget().0, 0);
}

#[tokio::test]
async fn extended_http_actor_admission_is_symmetric_and_raises_reorder_floor() {
    let mut fixture = HttpFixture::with_extended_window(tunnel_protocol::HttpWindow::KiB512).await;
    let registration = fixture.admit_http(0).await;
    let stream_id = registration.base.stream_id;
    fixture.registrations.push(registration);
    let stream = fixture.stream(stream_id);
    let selected = 512 * 1024_u64;
    let expected_frames = (selected as usize).div_ceil(tunnel_protocol::MAX_PAYLOAD_LEN) + 2;
    for direction in [Direction::ConnectorToRelay, Direction::RelayToConnector] {
        let state = stream.sequence.direction(direction);
        assert_eq!(state.send_credit(), selected);
        assert_eq!(state.receive_credit(), selected);
        assert!(state.limits().max_reorder_frames >= expected_frames);
        assert!(state.limits().max_reorder_bytes >= selected as usize);
    }
    assert_eq!(
        fixture.actor.snapshot().http_initial_response_windows,
        [0, 0, 1, 0]
    );
}

#[tokio::test]
async fn a_large_reply_grows_once_inside_the_pool_only_when_negotiated() {
    use tunnel_protocol::HttpWindow;
    let updates = |fixture: &mut HttpFixture| {
        fixture
            .drain_data()
            .into_iter()
            .filter(|frame| frame.kind == FrameKind::WindowUpdate)
            .map(|frame| frame.window)
            .collect::<Vec<_>>()
    };
    for negotiated in [false, true] {
        let mut fixture = HttpFixture::with_extended_window(HttpWindow::MiB1).await;
        let features = [
            tunnel_protocol::HTTP_WINDOW_SPLIT_FEATURE,
            HttpWindow::MiB1.feature().unwrap(),
            tunnel_protocol::HTTP_WINDOW_LARGE_POOL_FEATURE,
            tunnel_protocol::http_open::PROFILE_256_FEATURE,
        ]
        .map(str::to_owned);
        let session = fixture.actor.session_mut(&fixture.key).unwrap();
        session.http_windows = super::http_stream::HttpWindows::negotiate_configured_with_pool(
            &session.queue_budget,
            &features,
            HttpWindow::MiB1,
            true,
            true,
        );
        session.http_response_growth = negotiated;
        let registration = fixture.admit_http(0).await;
        let id = registration.base.stream_id;
        let operation = registration.base.operation_id.clone();
        fixture.registrations.push(registration);
        let _ = fixture.drain_data();
        let key = fixture.key.clone();
        let direction = Direction::ConnectorToRelay;
        let first = fixture
            .stream(id)
            .sequence
            .direction(direction)
            .receive_credit();
        assert_eq!(first, 1024 * 1024);
        fixture
            .actor
            .grow_http_response(&key, id, "another-operation", 1 << 30);
        assert!(updates(&mut fixture).is_empty());
        fixture
            .actor
            .grow_http_response(&key, id, &operation, 1 << 30);
        if !negotiated {
            assert!(updates(&mut fixture).is_empty());
            let state = fixture.stream(id).sequence.direction(direction);
            assert_eq!(state.receive_credit(), first);
            continue;
        }
        let published = updates(&mut fixture);
        let [grown] = published[..] else {
            panic!("expected one credit update, got {published:?}");
        };
        assert!((3 * 1024 * 1024..=HttpWindow::GROWN_BYTES as u64).contains(&grown));
        let state = fixture.stream(id).sequence.direction(direction);
        assert_eq!(state.receive_credit(), grown);
        assert!(state.limits().max_reorder_bytes as u64 >= grown);
        // A repeated hint cannot raise the credit again.
        fixture
            .actor
            .grow_http_response(&key, id, &operation, 1 << 30);
        assert!(updates(&mut fixture).is_empty());
        // The next upload and reply still get a whole first window.
        let (next, _) = {
            let session = fixture.actor.session_mut(&key).unwrap();
            let mut windows = session.http_windows;
            for stream in session.streams.values() {
                windows.reserve(stream.http.as_ref().unwrap());
            }
            windows.for_open(false)
        };
        assert_eq!(next, 1024 * 1024);
    }
}

#[tokio::test]
async fn extended_http_keeps_excess_reserved_after_peer_reset_until_the_last_ack() {
    let mut fixture = HttpFixture::with_extended_window(tunnel_protocol::HttpWindow::KiB512).await;
    // At 512 KiB the first 32 streams consume exactly the 12 MiB above
    // the reserved floors. Hold back the ACK of our RESET.
    for i in 0..32 {
        let registration = fixture.admit_http(i).await;
        fixture.registrations.push(registration);
    }
    fixture.send_request(1).await;
    let operation = fixture.registration(1).base.operation_id.clone();
    assert!(
        fixture
            .actor
            .reset_http_stream(&fixture.key, 1, &operation, reset_reason::ADAPTER_FAILURE,)
            .accepted
    );
    let frames = fixture.drain_data();
    let reset = frames
        .iter()
        .find(|f| f.kind == FrameKind::Reset)
        .expect("local RESET");
    assert_eq!(reset.sequence, 3);
    fixture
        .inbound(Frame::reset(
            EPOCH,
            GENERATION,
            1,
            1,
            2,
            reset_reason::ADAPTER_FAILURE,
        ))
        .await;
    assert!(!RelayActor::occupies_connector_stream_slot(
        fixture.stream(1)
    ));
    assert!(
        fixture
            .drain_data()
            .iter()
            .any(|f| f.kind == FrameKind::Ack)
    );
    assert!(
        fixture
            .drain_control()
            .iter()
            .all(|c| !matches!(c, ControlMessage::StreamForget(_)))
    );
    let reserved = fixture.admit_http(32).await;
    assert_eq!(
        fixture
            .stream(reserved.base.stream_id)
            .sequence
            .direction(Direction::ConnectorToRelay)
            .receive_credit(),
        128 * 1024
    );
    fixture.registrations.push(reserved);
    fixture.inbound(Frame::ack(EPOCH, GENERATION, 1, 3)).await;
    assert!(fixture.drain_control().iter().any(|c| matches!(c,
        ControlMessage::StreamForget(forget) if forget.stream_id == 1)));

    let released = fixture.admit_http(33).await;
    assert_eq!(
        fixture
            .stream(released.base.stream_id)
            .sequence
            .direction(Direction::ConnectorToRelay)
            .receive_credit(),
        512 * 1024
    );
    assert_eq!(
        fixture.actor.snapshot().http_initial_response_windows,
        [1, 0, 33, 0]
    );
}

/// An exit's answer can carry the ACK of the request it answers. The relay
/// holds that request's bytes until then, so with no other room left they
/// make place for the answer, as they did when the ACK came in a frame of its
/// own just before.
#[tokio::test]
async fn an_answer_finds_room_in_the_request_that_it_acknowledges() {
    let mut fixture = HttpFixture::with_upload_replay().await;
    let response = response_bytes();
    let first = &response[..WINDOW / 2];
    let second = &response[WINDOW / 2..];
    for stream_id in 1..=SLOW_STREAMS as u64 {
        fixture.response_data(stream_id, 1, first).await;
        fixture.response_data(stream_id, 2, second).await;
    }
    fixture.assert_boundary();
    let (_, data_limit) = fixture.session_budget();

    let answered = SIBLING + 1;
    let sent = fixture
        .stream(answered)
        .sequence
        .direction(Direction::RelayToConnector)
        .last_emitted();
    fixture
        .inbound(Frame::data(
            fixture.key.epoch,
            fixture.carrier.generation,
            answered,
            1,
            sent,
            first.to_vec(),
        ))
        .await;
    assert!(
        fixture
            .drain_data()
            .iter()
            .all(|frame| frame.kind == FrameKind::Ack),
        "the answer is taken"
    );
    let stream = fixture.stream(answered);
    assert!(!stream.closed.is_cancelled());
    assert_eq!(stream.budget_bytes, first.len(), "only the answer is left");
    assert_eq!(
        fixture.session_budget().0,
        data_limit - WINDOW + first.len()
    );

    // An ACK that covers nothing new frees nothing: the lane is full again,
    // and the answer that needs more is refused alone.
    let (used, _) = fixture.session_budget();
    assert!(
        fixture.actor.sessions[&fixture.key.scope()]
            .queue_budget
            .reserve_data(data_limit - used)
    );
    let frames = fixture.response_data(TARGET, 1, first).await;
    assert!(frames.iter().any(|frame| frame.kind == FrameKind::Reset));
    assert!(fixture.actor.sessions.contains_key(&fixture.key.scope()));
}

#[tokio::test]
async fn m4_47_exact_saturation_scopes_overload_and_forgets_only_target() {
    let capture_exchange_log = crate::http_forward_diagnostics::exchange_log_enabled();
    let mut exchange_log = crate::actor::CapturedLog::default();
    // This test uses Tokio's current-thread flavor, so the scoped subscriber
    // captures the actor's warning without changing other tests' subscribers.
    let _exchange_log_guard = capture_exchange_log.then(|| {
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_writer(exchange_log.writer())
            .with_env_filter("tunnel_relay::http_forward_exchange=warn")
            .with_ansi(false)
            .finish();
        tracing::subscriber::set_default(subscriber)
    });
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
    let (total_charge_before_pressure, ordinary_data_limit_before_pressure) =
        fixture.session_budget();
    let borrowed_replay_before_pressure = fixture.actor.sessions[&fixture.key.scope()]
        .queue_budget
        .borrowed_replay();
    let ordinary_charge_before_pressure =
        total_charge_before_pressure.saturating_sub(borrowed_replay_before_pressure);
    assert_eq!(ordinary_data_limit_before_pressure, 4_063_232);
    assert_eq!(
        total_charge_before_pressure,
        ordinary_data_limit_before_pressure
    );
    assert_eq!(borrowed_replay_before_pressure, 0);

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
    if capture_exchange_log {
        let log = exchange_log.text();
        assert_eq!(
            log.matches("m3_56_http_response_data_pressure_abandoned")
                .count(),
            1,
            "only the first accepted pressure DATA gets a witness: {log}"
        );
        assert!(
            log.contains("\"recovery_data_previously_omitted\":false"),
            "{log}"
        );
        assert!(
            log.contains("\"pressure_source\":\"ordinary_data_budget_refusal\""),
            "{log}"
        );
        assert!(log.contains("\"reset_reason\":4004"), "{log}");
        assert!(log.contains("request_id"), "{log}");
        for (field, value) in [
            ("ordinary_charge_bytes", ordinary_charge_before_pressure),
            ("borrowed_replay_bytes", borrowed_replay_before_pressure),
            ("total_charge_bytes", total_charge_before_pressure),
            (
                "ordinary_data_limit_bytes",
                ordinary_data_limit_before_pressure,
            ),
        ] {
            assert!(log.contains(&format!("\"{field}\":{value}")), "{log}");
        }
    }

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

/// What the exit heard about one stream.
#[derive(Debug, Default, PartialEq)]
struct Replies {
    ack: u64,
    window: u64,
    ends: Vec<(FrameKind, u64)>,
}

/// Everything that a row of frames may change and someone else can see.
#[derive(Debug, PartialEq)]
struct RowOutcome {
    /// What each reader got, in order, with bytes joined: how they are cut
    /// into reads is the only thing that a row may change.
    read: Vec<(Vec<u8>, Option<HttpRead>)>,
    replies: [Replies; 2],
    credit_owed: Vec<Option<u64>>,
    budget: (usize, usize),
    ended: Option<String>,
}

/// Apply `frames` cut into commands of the given sizes, with a reader that
/// asks again as soon as it got something, if `reading`.
async fn row_outcome(frames: &[Vec<u8>], cuts: &[usize], reading: bool) -> RowOutcome {
    let mut f = HttpFixture::new(2).await;
    let mut waiting: Vec<_> = [1, 2].map(|id| reading.then(|| f.read(id))).into();
    let mut read = vec![(Vec::new(), None), (Vec::new(), None)];
    let mut replies = [Replies::default(), Replies::default()];
    let mut rest = frames;
    for &cut in cuts {
        let (row, behind) = rest.split_at(cut);
        rest = behind;
        let mut batch = super::InboundBatch::new(&row[0]);
        for bytes in &row[1..] {
            assert!(batch.has_room(bytes.len()), "the test's rows fit");
            batch.push(bytes);
        }
        f.actor
            .handle(super::Command::InboundFrames {
                carrier: f.carrier.clone().into(),
                frames: batch.frames,
            })
            .await;
        f.maintain_http().await;
        for id in [1, 2] {
            let slot = id as usize - 1;
            while let Some(mut reader) = waiting[slot].take() {
                match reader.try_recv() {
                    Err(oneshot::error::TryRecvError::Empty) => {
                        waiting[slot] = Some(reader);
                        break;
                    }
                    Err(oneshot::error::TryRecvError::Closed) => {
                        read[slot].1 = Some(HttpRead::Closed);
                    }
                    Ok(HttpRead::Data(bytes)) => {
                        read[slot].0.extend(bytes);
                        waiting[slot] = Some(f.read(id));
                    }
                    Ok(HttpRead::Last(bytes)) => {
                        read[slot].0.extend(bytes);
                        read[slot].1 = Some(HttpRead::Fin);
                    }
                    // As `ActorReader` reads a stream that a RESET ended.
                    Ok(HttpRead::Closed) => {
                        let reset = *f.registration(id).peer_reset.borrow();
                        read[slot].1 = Some(
                            reset.map_or(HttpRead::Closed, |reset| HttpRead::Reset(reset.reason)),
                        );
                    }
                    Ok(end) => read[slot].1 = Some(end),
                }
            }
        }
        for frame in f.drain_data() {
            let reply = &mut replies[frame.stream_id as usize - 1];
            match frame.kind {
                FrameKind::Ack => {
                    assert!(frame.ack >= reply.ack, "an ACK never goes back");
                    reply.ack = frame.ack;
                }
                FrameKind::WindowUpdate => {
                    assert!(frame.window >= reply.window, "credit never goes back");
                    reply.window = frame.window;
                }
                kind => reply.ends.push((kind, frame.sequence)),
            }
        }
    }
    let scope = f.key.scope();
    let ended = (!f.actor.sessions.contains_key(&scope)).then(|| {
        let event = f
            .actor
            .session_terminal_events
            .back()
            .expect("why it ended");
        event.reason.to_string()
    });
    let session = f.actor.sessions.get(&scope);
    let credit_owed = [1, 2]
        .map(|id| {
            let stream = session?.streams.get(&id)?;
            Some(stream.http.as_ref()?.credit_owed())
        })
        .into();
    let budget = session.map_or((0, 0), |_| f.session_budget());
    RowOutcome {
        read,
        replies,
        credit_owed,
        budget,
        ended,
    }
}

/// All ways to cut `len` frames into commands.
fn all_cuts(len: usize) -> Vec<Vec<usize>> {
    (0..1_u32 << (len - 1))
        .map(|mask| {
            let mut cuts = vec![1];
            for place in 0..len - 1 {
                if mask >> place & 1 == 1 {
                    cuts.push(1);
                } else {
                    *cuts.last_mut().expect("one cut") += 1;
                }
            }
            cuts
        })
        .collect()
}

#[tokio::test]
async fn frames_in_one_command_do_what_they_do_one_by_one() {
    let data = |stream, sequence, byte: u8, len| {
        Frame::data(EPOCH, GENERATION, stream, sequence, 2, vec![byte; len])
    };
    let fin = |stream, sequence| Frame::fin(EPOCH, GENERATION, stream, sequence, 2);
    let reset = |stream, sequence| {
        Frame::reset(
            EPOCH,
            GENERATION,
            stream,
            sequence,
            2,
            reset_reason::ADAPTER_FAILURE,
        )
    };
    let mut stale = data(1, 2, 7, 10);
    stale.generation = GENERATION + 1;
    let rows: [(&str, Vec<Frame>, Option<&str>); 9] = [
        (
            "two answers, one behind the other",
            vec![data(1, 1, 1, 900), fin(1, 2), data(2, 1, 2, 40), fin(2, 2)],
            None,
        ),
        (
            "two answers in turns",
            vec![
                data(1, 1, 1, 900),
                data(2, 1, 2, 40),
                data(1, 2, 3, 100),
                fin(2, 2),
                fin(1, 3),
            ],
            None,
        ),
        (
            "a reset before what it follows",
            vec![reset(1, 2), data(2, 1, 9, 5), data(1, 1, 1, 10), fin(2, 2)],
            None,
        ),
        (
            "a reset behind bytes",
            vec![data(1, 1, 1, 30), data(2, 1, 2, 40), reset(1, 2), fin(2, 2)],
            None,
        ),
        (
            "a reset behind a FIN",
            vec![data(1, 1, 1, 30), fin(1, 2), reset(1, 3)],
            None,
        ),
        (
            "the same frame again",
            vec![data(1, 1, 1, 30), data(1, 1, 1, 30), fin(1, 2), fin(1, 2)],
            None,
        ),
        (
            "a frame that contradicts an earlier one",
            vec![data(1, 1, 1, 30), data(1, 1, 2, 30), data(2, 1, 2, 40)],
            Some("INVALID_SEQUENCE"),
        ),
        (
            "a frame of another carrier's time",
            vec![data(1, 1, 1, 30), stale, data(2, 1, 2, 40)],
            Some("STALE_DATA"),
        ),
        (
            "a stream that nobody opened",
            vec![data(2, 1, 2, 40), data(9, 1, 1, 30), fin(2, 2)],
            Some("UNKNOWN_STREAM"),
        ),
    ];
    for (name, row, ended) in rows {
        let frames: Vec<_> = row.iter().map(|frame| frame.encode().unwrap()).collect();
        for reading in [true, false] {
            let alone = row_outcome(&frames, &vec![1; frames.len()], reading).await;
            assert_eq!(alone.ended.as_deref(), ended, "{name}");
            for cuts in all_cuts(frames.len()) {
                let together = row_outcome(&frames, &cuts, reading).await;
                if ended.is_some() {
                    // The readers lose their session either way. How much
                    // they got before that was a race, and still is.
                    assert_eq!(together.ended, alone.ended, "{name}, cut {cuts:?}");
                    assert_eq!(together.budget, alone.budget);
                } else {
                    assert_eq!(together, alone, "{name}, cut {cuts:?}, reading {reading}");
                }
            }
        }
    }
}

#[tokio::test]
async fn an_answers_last_bytes_and_its_fin_reach_a_waiting_reader_in_one_go() {
    let mut f = HttpFixture::new(1).await;
    let mut read = f.read(1);
    let data = Frame::data(EPOCH, GENERATION, 1, 1, 2, vec![5; 32]);
    let fin = Frame::fin(EPOCH, GENERATION, 1, 2, 2);
    let mut batch = super::InboundBatch::new(&data.encode().unwrap());
    batch.push(&fin.encode().unwrap());
    f.actor
        .handle(super::Command::InboundFrames {
            carrier: f.carrier.clone().into(),
            frames: batch.frames,
        })
        .await;
    assert_eq!(read.try_recv(), Ok(HttpRead::Last(vec![5; 32])));
    f.drain_data();
    assert_eq!(f.session_budget().0, 0);

    // A reader that left in the meantime takes neither with it.
    let mut f = HttpFixture::new(1).await;
    drop(f.read(1));
    f.inbound(Frame::data(EPOCH, GENERATION, 1, 1, 2, vec![5; 32]))
        .await;
    f.inbound(Frame::fin(EPOCH, GENERATION, 1, 2, 2)).await;
    f.drain_data();
    assert_eq!(f.session_budget().0, 32);
    assert_eq!(f.read(1).try_recv(), Ok(HttpRead::Last(vec![5; 32])));
    f.drain_data();
    assert_eq!(f.session_budget().0, 0);
}

#[test]
fn a_row_holds_no_more_bytes_than_one_frame_may_and_only_a_few_frames() {
    let largest = vec![0; tunnel_protocol::frame::MAX_FRAME_LEN];
    assert!(!super::InboundBatch::new(&largest).has_room(1));
    let mut row = super::InboundBatch::new(&[0; 36]);
    assert!(!row.has_room(largest.len() - 35));
    assert!(row.has_room(largest.len() - 36));
    for _ in 1..super::InboundBatch::FRAMES {
        assert!(row.has_room(36));
        row.push(&[0; 36]);
    }
    assert!(!row.has_room(0));
}

#[tokio::test]
async fn frames_behind_a_revoked_session_or_a_retired_carrier_do_nothing() {
    let frames = || {
        let data = Frame::data(EPOCH, GENERATION, 1, 1, 2, vec![5; 32]);
        let mut batch = super::InboundBatch::new(&data.encode().unwrap());
        batch.push(&Frame::fin(EPOCH, GENERATION, 1, 2, 2).encode().unwrap());
        batch.frames
    };
    // The session ended between the socket's read and the actor's turn.
    let mut f = HttpFixture::new(1).await;
    let mut read = f.read(1);
    let key = f.key.clone();
    f.actor.disconnect_control(key).await;
    let carrier = f.carrier.clone();
    f.actor
        .handle(super::Command::InboundFrames {
            carrier: carrier.into(),
            frames: frames(),
        })
        .await;
    assert!(!matches!(
        read.try_recv(),
        Ok(HttpRead::Data(_) | HttpRead::Last(_) | HttpRead::Fin)
    ));
    // Frames of a socket that isn't the session's any more.
    let mut f = HttpFixture::new(1).await;
    let mut read = f.read(1);
    let mut carrier = f.carrier.clone();
    carrier.connection_id.push('x');
    f.actor
        .handle(super::Command::InboundFrames {
            carrier: carrier.into(),
            frames: frames(),
        })
        .await;
    assert!(matches!(
        read.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    assert_eq!(f.session_budget().0, 0);
}

/// T3 Code's apps keep a WebSocket for as long as they are open.
#[tokio::test]
async fn open_websockets_leave_whole_windows_and_get_one_for_a_large_transfer() {
    use super::HttpOpening;
    use tunnel_protocol::HttpWindow;
    let mut fixture = HttpFixture::with_extended_window(HttpWindow::MiB1).await;
    let features = [
        tunnel_protocol::HTTP_WINDOW_SPLIT_FEATURE,
        HttpWindow::MiB1.feature().unwrap(),
        tunnel_protocol::HTTP_WINDOW_LARGE_POOL_FEATURE,
        tunnel_protocol::http_open::PROFILE_256_FEATURE,
    ]
    .map(str::to_owned);
    let session = fixture.actor.session_mut(&fixture.key).unwrap();
    session.http_windows = super::http_stream::HttpWindows::negotiate_configured_with_pool(
        &session.queue_budget,
        &features,
        HttpWindow::MiB1,
        true,
        true,
    );
    session.http_response_growth = true;
    let credit = |fixture: &HttpFixture, id: u64| {
        let direction = Direction::ConnectorToRelay;
        let state = fixture.stream(id).sequence.direction(direction);
        state.receive_credit()
    };
    for index in 0..8 {
        let registration = fixture.admit_request(index, HttpOpening::WebSocket).await;
        let id = registration.base.stream_id;
        fixture.registrations.push(registration);
        assert_eq!(credit(&fixture, id), 256 * 1024);
    }
    let transfer = fixture.admit_request(8, HttpOpening::Proxy).await;
    let transfer_id = transfer.base.stream_id;
    fixture.registrations.push(transfer);
    assert_eq!(credit(&fixture, transfer_id), 1024 * 1024);
    fixture.drain_data();

    // The first WebSocket carries a file. Its window grows once.
    let id = fixture.registrations[0].base.stream_id;
    fixture.send_request(id).await;
    let payload = vec![7; 60 * 1024];
    let mut grown = 0;
    for sequence in 1..=80 {
        fixture.send_response_chunk(id, sequence, &payload).await;
        assert_eq!(fixture.take_chunk(id).await.len(), payload.len());
        for frame in fixture.drain_data() {
            fixture.connectors[id as usize - 1]
                .receive_frame(Direction::RelayToConnector, &frame)
                .expect("valid relay reply");
        }
        let window = credit(&fixture, id) - sequence * payload.len() as u64;
        assert!(window == 256 * 1024 || window > 512 * 1024, "{window}");
        grown += u64::from(window > 256 * 1024);
        assert!(window <= HttpWindow::FRAMED_MIB1_BYTES as u64);
    }
    // 2 MiB are 35 of these pieces.
    assert_eq!(grown, 80 - 34);
    let sibling = fixture.registrations[1].base.stream_id;
    assert_eq!(credit(&fixture, sibling), 256 * 1024);
    let transfer = fixture.admit_request(9, HttpOpening::Proxy).await;
    assert_eq!(credit(&fixture, transfer.base.stream_id), 1024 * 1024);
    fixture.registrations.push(transfer);
}
