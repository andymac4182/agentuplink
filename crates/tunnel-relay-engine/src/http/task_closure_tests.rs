//! EC-061 closure half: the control, data and consumer adapter task bodies
//! must each report a bounded lifecycle stage and cause, recorded before the
//! owner state that tuple refers to is unregistered.
//!
//! The ordering half (803520b) put an `OwnerUnregisterEvent` tombstone on the
//! same diagnostic clock the fault tuples use.  These regressions close the
//! other half by driving the real exit of each task body and asserting the
//! *same* predicate that half established:
//!
//! ```text
//! closure.sequence < unregister.sequence
//! ```
//!
//! which holds only if the closure's `record_closure` released the shared
//! diagnostics mutex before the unregister's `stamp` acquired it, and hence
//! before the removal that follows that stamp in the actor's program order.
//!
//! What these tests do and do not prove is stated exactly.
//!
//! * They drive `finish_control_task`, `finish_data_task` and
//!   `finish_consumer_task` — the single exit each task body funnels through.
//!   The record and the unregister hand-off live in one function there, so
//!   the ordering these assertions check is the production ordering, not a
//!   re-implementation of it.
//! * They do NOT prove the cause selection inside each socket loop.  Each
//!   break sets `closure_cause` before breaking; that is placement, and a
//!   mutation that mislabels one break is not detectable here.  Driving every
//!   break of the control and data loops needs a real mTLS device socket,
//!   because `TlsIdentity` has no constructor outside the transport crate's
//!   completed handshake.  That is a harness concern, recorded as a limit
//!   rather than implied away.
//! * They do NOT prove stamp placement relative to the removal.  As the
//!   ordering half already recorded, a mutation that relocates a stamp to
//!   after the removal it marks is not detectable by a single-threaded test:
//!   nothing can interleave a record into the window such a relocation opens.
//!   Stamp-before-removal stays an analytical property argued at the call
//!   sites.
//!
//! `predicate_can_fail` is the permanent negative control: a closure recorded
//! after the unregister lands on the far side of the same tombstone, so the
//! predicate above is shown to be capable of failing rather than vacuous.

use std::{collections::BTreeSet, sync::Arc, time::Duration};

use chrono::{Duration as ChronoDuration, Utc};
use rcgen::KeyPair;
use tokio::time::timeout;
use tunnel_catalog::{
    ApprovedJwk, AuthenticatedConsumer, Catalog, CatalogFixture, CredentialRecord, FixtureDevice,
    GrantSpec, MembershipRecord, MembershipRole, MemoryCatalog, OidcConfig, OidcVerifier,
    PermissionSet, PrincipalIdentity, ServiceSpec, TenantRecord, UserRecord,
};
use tunnel_protocol::{ControlMessage, Hello};
use uuid::Uuid;

use super::{finish_consumer_task, finish_control_task, finish_data_task, wire};
use crate::{
    RelayError,
    actor::{DataRegistration, RelayHandle, SessionKey},
    config::RelayOptions,
    peer_fault_diagnostics::{
        TaskClosureCause, TaskClosureEventSnapshot, TaskClosureScope, TaskClosureStage,
    },
    runtime::{OwnerUnregisterEvent, OwnerUnregisterKind, RelaySnapshot},
};

const ISSUER: &str = "https://task-closure-issuer.example";
const AUDIENCE: &str = "task-closure-audience";
const SUBJECT: &str = "task-closure-consumer";
const DEVICE_SPKI: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
const BUDGET: Duration = Duration::from_secs(5);

fn tenant_id() -> Uuid {
    Uuid::from_u128(0x6100_0000_0000_0000_0000_0000_0000_0001)
}

fn user_id() -> Uuid {
    Uuid::from_u128(0x6100_0000_0000_0000_0000_0000_0000_0002)
}

fn device_id() -> Uuid {
    Uuid::from_u128(0x6100_0000_0000_0000_0000_0000_0000_0003)
}

fn service_id() -> Uuid {
    Uuid::from_u128(0x6100_0000_0000_0000_0000_0000_0000_0004)
}

fn oidc_verifier() -> Arc<OidcVerifier> {
    let key = KeyPair::generate_for(&rcgen::PKCS_ED25519).expect("OIDC signing key");
    let approved = ApprovedJwk::from_ed25519_der("task-closure", key.public_key_raw())
        .expect("OIDC verification key");
    let config =
        OidcConfig::new(ISSUER, [AUDIENCE.to_owned()], vec![approved]).expect("OIDC config");
    Arc::new(OidcVerifier::new(config).expect("OIDC verifier"))
}

fn catalog_fixture() -> CatalogFixture {
    let now = Utc::now();
    CatalogFixture {
        tenants: vec![TenantRecord {
            tenant_id: tenant_id(),
            display_name: "task-closure tenant".to_owned(),
            active: true,
        }],
        users: vec![UserRecord {
            user_id: user_id(),
            display_name: "task-closure consumer".to_owned(),
        }],
        identities: vec![PrincipalIdentity {
            issuer: ISSUER.to_owned(),
            subject: SUBJECT.to_owned(),
            user_id: user_id(),
        }],
        memberships: vec![MembershipRecord {
            tenant_id: tenant_id(),
            user_id: user_id(),
            role: MembershipRole::Member,
            active: true,
        }],
        devices: vec![FixtureDevice {
            tenant_id: tenant_id(),
            device_id: device_id(),
            owner_user_id: user_id(),
            display_name: "task-closure device".to_owned(),
            active: true,
            last_seen_at: Some(now),
        }],
        credentials: vec![CredentialRecord {
            tenant_id: tenant_id(),
            device_id: device_id(),
            credential_id: Uuid::from_u128(0x6100_0000_0000_0000_0000_0000_0000_0005),
            spki_fingerprint: DEVICE_SPKI.to_owned(),
            serial: Some("task-closure-device".to_owned()),
            not_before: now - ChronoDuration::seconds(1),
            expires_at: now + ChronoDuration::minutes(5),
            revoked_at: None,
            active: true,
        }],
        services: vec![ServiceSpec {
            tenant_id: tenant_id(),
            device_id: device_id(),
            service_id: service_id(),
            service_type: "echo".to_owned(),
            display_name: "Echo".to_owned(),
            capabilities: serde_json::json!({"operations": ["echo:invoke"]}),
            version: 1,
            active: true,
        }],
        grants: vec![GrantSpec {
            tenant_id: tenant_id(),
            principal_id: user_id(),
            device_id: device_id(),
            service_id: service_id(),
            permissions: PermissionSet {
                operations: BTreeSet::from(["echo:invoke".to_owned()]),
            },
            constraints: serde_json::json!({}),
            expires_at: Some(now + ChronoDuration::minutes(5)),
            active: true,
        }],
    }
}

/// A relay with one admitted device session and one attached data carrier:
/// exactly the owner state the three task bodies unregister at their exits.
struct Stage {
    handle: RelayHandle,
    catalog: Arc<MemoryCatalog>,
    key: SessionKey,
    _control_rx: tokio::sync::mpsc::Receiver<crate::actor::ControlOutbound>,
    control_place: Option<crate::actor::CleanupPlace>,
    data: DataRegistration,
}

impl Stage {
    async fn start(label: &str) -> Self {
        Self::start_with(label, |_| {}).await
    }

    async fn start_with(label: &str, limit: impl FnOnce(&mut crate::RelayLimits)) -> Self {
        let catalog = Arc::new(MemoryCatalog::new());
        catalog
            .seed_fixture(&catalog_fixture())
            .await
            .expect("seed task-closure catalog");
        let mut options = RelayOptions::new(oidc_verifier());
        options.node_id = format!("{label}-node");
        options.boot_id = format!("{label}-boot");
        limit(&mut options.limits);
        let handle = RelayHandle::spawn(options, catalog.clone());

        let device = catalog
            .resolve_device(DEVICE_SPKI, Utc::now())
            .await
            .expect("resolve device")
            .expect("device identity");
        let mut hello = Hello::new(format!("{label}-hello"), device_id().to_string(), 1, 0);
        hello.features = vec![
            wire::M1_PROFILE_FEATURE.to_owned(),
            wire::ORDERED_ROTATION_FEATURE.to_owned(),
            "echo".to_owned(),
        ];
        let registration = handle
            .register_forwarded_control(device, DEVICE_SPKI.to_owned(), hello)
            .await
            .expect("admit control session");
        let key = registration.key.clone();
        let ticket = match wire::parse_control(registration.welcome.as_bytes()).expect("WELCOME") {
            ControlMessage::Welcome(welcome) => welcome.attachment_ticket,
            other => panic!("unexpected registration response: {other:?}"),
        };
        // Owner admission advances the catalog owner epoch; resolve again so
        // the carrier attaches behind the same generation fence a real data
        // socket proves.
        let data_device = catalog
            .resolve_device(DEVICE_SPKI, Utc::now())
            .await
            .expect("resolve data device")
            .expect("data device identity");
        let data_registration = handle
            .attach_forwarded_data(data_device, DEVICE_SPKI.to_owned(), ticket)
            .await
            .expect("attach data carrier");

        Self {
            handle,
            catalog,
            key,
            _control_rx: registration.rx,
            control_place: registration.place,
            data: data_registration,
        }
    }

    /// A stream that another relay forwards.
    async fn open_forwarded(
        &mut self,
        request: &str,
    ) -> Result<crate::actor::ConsumerStreamRegistration, RelayError> {
        let consumer = AuthenticatedConsumer {
            tenant_id: tenant_id(),
            principal_id: user_id(),
        };
        let now = Utc::now();
        let grant = self
            .catalog
            .authorize(&consumer, device_id(), service_id(), now, now)
            .await
            .expect("authorize consumer")
            .expect("grant snapshot");
        let expires = now + ChronoDuration::minutes(1);
        let stream = self
            .handle
            .open_forwarded_echo_stream(
                consumer,
                device_id(),
                service_id(),
                grant,
                expires,
                (request.to_owned(), None),
            )
            .await;
        while self._control_rx.try_recv().is_ok() {}
        stream
    }

    async fn snapshot(&self) -> RelaySnapshot {
        timeout(BUDGET, self.handle.snapshot())
            .await
            .expect("snapshot within its bound")
            .expect("relay snapshot")
    }

    async fn shutdown(self) {
        let _ = self.handle.shutdown().await;
    }
}

/// The closure tuple this stage's session recorded at the named stage.
fn closure_for<'a>(
    snapshot: &'a RelaySnapshot,
    key: &SessionKey,
    stage: TaskClosureStage,
) -> &'a TaskClosureEventSnapshot {
    snapshot
        .peer_fault_diagnostics
        .closures
        .iter()
        .find(|closure| {
            closure.stage == stage
                && closure.session_id == key.session_id
                && closure.epoch == key.epoch
                && closure.device_id == key.device_id
        })
        .unwrap_or_else(|| {
            panic!(
                "no {} closure tuple was recorded for session {}; recorded: {:?}",
                stage.as_str(),
                key.session_id,
                snapshot.peer_fault_diagnostics.closures,
            )
        })
}

/// The unregister tombstone this stage's session produced for `kind`.
fn unregister_for<'a>(
    snapshot: &'a RelaySnapshot,
    key: &SessionKey,
    kind: OwnerUnregisterKind,
) -> &'a OwnerUnregisterEvent {
    snapshot
        .owner_unregister_events
        .iter()
        .find(|event| {
            event.kind == kind
                && event.session_id == key.session_id
                && event.epoch == key.epoch
                && event.device_id == key.device_id.to_string()
        })
        .unwrap_or_else(|| {
            panic!(
                "no {} unregister tombstone was stamped for session {}; recorded: {:?}",
                kind.as_str(),
                key.session_id,
                snapshot.owner_unregister_events,
            )
        })
}

/// The whole point of the row, in one predicate.
fn assert_sequenced_before(
    closure: &TaskClosureEventSnapshot,
    unregister: &OwnerUnregisterEvent,
    leg: &str,
) {
    assert!(
        closure.sequence < unregister.sequence,
        "{leg}: closure tuple ({}, {}) at sequence {} must be recorded before the {} unregister it \
         refers to, which is stamped at sequence {}",
        closure.stage.as_str(),
        closure.cause.as_str(),
        closure.sequence,
        unregister.kind.as_str(),
        unregister.sequence,
    );
    assert!(
        closure.observed_at_ms <= unregister.unregistered_at_ms,
        "{leg}: closure timestamp {} must not follow the unregister timestamp {}",
        closure.observed_at_ms,
        unregister.unregistered_at_ms,
    );
}

#[tokio::test]
async fn control_task_closure_is_recorded_before_the_session_unregister() {
    let stage = Stage::start("control-closure").await;
    let key = stage.key.clone();
    let mut cleanup = stage.handle.control_cleanup_guard(key.clone(), None);

    // The production exit of `handle_control`: record, then hand the close to
    // the actor.  `disconnect_control` closes the session, which the ordering
    // half stamps as `OwnerUnregisterKind::Session`.
    finish_control_task(
        &stage.handle,
        key.clone(),
        TaskClosureCause::PeerClosed,
        &mut cleanup,
    )
    .await;

    // Commands are one ordered mailbox, so the snapshot that follows is taken
    // after the disconnect was applied.  Nothing here polls or races.
    let snapshot = stage.snapshot().await;
    let closure = closure_for(&snapshot, &key, TaskClosureStage::Control);
    assert_eq!(closure.cause, TaskClosureCause::PeerClosed);
    assert_eq!(closure.tenant_id, tenant_id());
    assert_eq!(
        closure.stream_id, None,
        "the control task unregisters a session, not one stream"
    );
    let unregister = unregister_for(&snapshot, &key, OwnerUnregisterKind::Session);
    assert_sequenced_before(closure, unregister, "control");

    // A closure is a lifecycle end, never a peer fault: it must not have
    // moved any fault counter or the fault ring.
    assert_eq!(snapshot.peer_fault_diagnostics.fault_count, 0);
    assert!(snapshot.peer_fault_diagnostics.recent.is_empty());
    assert_eq!(
        snapshot
            .peer_fault_diagnostics
            .closure_stage_counts
            .get("control"),
        Some(&1),
    );
    stage.shutdown().await;
}

#[tokio::test]
async fn data_task_closure_is_recorded_before_the_data_carrier_unregister() {
    let mut stage = Stage::start("data-closure").await;
    let key = stage.key.clone();
    let mut cleanup = stage
        .handle
        .data_cleanup_guard(stage.data.carrier.clone(), stage.data.place.take());

    // The production exit of `handle_data`.  `disconnect_data` drops the
    // active carrier, stamped as `OwnerUnregisterKind::DataCarrier`.
    finish_data_task(
        &stage.handle,
        &mut stage.data,
        TaskClosureCause::ServerClose,
        &mut cleanup,
    )
    .await;

    let snapshot = stage.snapshot().await;
    let closure = closure_for(&snapshot, &key, TaskClosureStage::Data);
    assert_eq!(closure.cause, TaskClosureCause::ServerClose);
    let unregister = unregister_for(&snapshot, &key, OwnerUnregisterKind::DataCarrier);
    assert_sequenced_before(closure, unregister, "data");

    assert_eq!(snapshot.peer_fault_diagnostics.fault_count, 0);
    assert_eq!(
        snapshot
            .peer_fault_diagnostics
            .closure_stage_counts
            .get("data"),
        Some(&1),
    );
    stage.shutdown().await;
}

#[tokio::test]
async fn consumer_task_closure_is_recorded_before_the_consumer_stream_unregister() {
    let stage = Stage::start("consumer-closure").await;
    let key = stage.key.clone();
    let consumer = AuthenticatedConsumer {
        tenant_id: tenant_id(),
        principal_id: user_id(),
    };
    let now = Utc::now();
    let grant = stage
        .catalog
        .authorize(&consumer, device_id(), service_id(), now, now)
        .await
        .expect("authorize consumer")
        .expect("grant snapshot");
    let registration = stage
        .handle
        .open_echo_stream(
            consumer,
            device_id(),
            service_id(),
            grant,
            now + ChronoDuration::minutes(1),
        )
        .await
        .expect("open consumer stream");
    let stream_id = registration.stream_id;
    let operation_id = registration.operation_id.clone();
    let mut cleanup =
        stage
            .handle
            .echo_cleanup_guard(key.clone(), stream_id, operation_id.clone(), None, None);

    // The production exit of `handle_consumer_stream`.  The close releases
    // this stream's owner-side registration, stamped as
    // `OwnerUnregisterKind::ConsumerStream`.
    finish_consumer_task(
        &stage.handle,
        key.clone(),
        stream_id,
        operation_id,
        None,
        TaskClosureCause::StreamClosed,
        &mut cleanup,
    )
    .await;

    let snapshot = stage.snapshot().await;
    let closure = closure_for(&snapshot, &key, TaskClosureStage::ConsumerStream);
    assert_eq!(closure.cause, TaskClosureCause::StreamClosed);
    assert_eq!(
        closure.stream_id,
        Some(stream_id),
        "the consumer adapter unregisters one stream inside the session",
    );
    let unregister = unregister_for(&snapshot, &key, OwnerUnregisterKind::ConsumerStream);
    assert_sequenced_before(closure, unregister, "consumer");

    assert_eq!(snapshot.peer_fault_diagnostics.fault_count, 0);
    assert_eq!(
        snapshot
            .peer_fault_diagnostics
            .closure_stage_counts
            .get("consumer_stream"),
        Some(&1),
    );
    stage.shutdown().await;
}

/// Another relay goes, and with it the streams it forwarded, in the moment in
/// which the device's own sockets end and those of earlier rotations are still
/// being closed.  Every place in the queue for them is used, and before the
/// actor runs once.  It hears of each, and the relay goes on.
#[tokio::test]
async fn forwarded_streams_and_sockets_that_end_together_do_not_end_the_relay() {
    let (mut stage, guards) = every_place_is_taken("ended-together").await;
    let key = stage.key.clone();
    let places = guards.len();
    // The bound: one more is refused before the actor is asked.
    let refused = stage.open_forwarded("one-too-many").await;
    assert!(matches!(refused, Err(RelayError::StreamLimit)));
    drop(guards);

    let ended = async {
        while !stage.snapshot().await.sessions.is_empty() {
            tokio::task::yield_now().await;
        }
    };
    timeout(BUDGET, ended).await.expect("the session ends");
    let snapshot = stage.snapshot().await;
    unregister_for(&snapshot, &key, OwnerUnregisterKind::Session);
    // The actor answers between two batches, so the last may still be queued.
    let every_place = async {
        let mut back = Vec::new();
        while back.len() < places {
            match stage.handle.cleanup_place(RelayError::StreamLimit) {
                Ok(place) => back.push(place),
                Err(_) => tokio::task::yield_now().await,
            }
        }
    };
    timeout(BUDGET, every_place)
        .await
        .expect("every place is free again");
    stage.shutdown().await;
}

/// The relay stops in that moment.  What has ended does not hold it up.
#[tokio::test]
async fn a_relay_stops_while_every_cleanup_place_is_used() {
    let (stage, guards) = every_place_is_taken("ended-at-shutdown").await;
    let mut guards = guards.into_iter();
    // Some fire before it stops, some while and some after.
    guards.by_ref().take(40).for_each(drop);
    let stopping = tokio::spawn({
        let handle = stage.handle.clone();
        async move { handle.shutdown().await }
    });
    tokio::task::yield_now().await;
    guards.by_ref().take(40).for_each(drop);
    let stopped = timeout(BUDGET, stopping).await.expect("the relay stops");
    stopped.expect("its task").expect("in order");
    guards.for_each(drop);
    // Who asks now hears that it has stopped, not that it is full.
    let place = stage.handle.cleanup_place(RelayError::StreamLimit);
    assert!(matches!(place, Err(RelayError::Shutdown)));
}

/// One device with all the streams it may have, forwarded by another relay,
/// and sockets of earlier rotations in every place that is left.
async fn every_place_is_taken(label: &str) -> (Stage, Vec<crate::actor::TerminalCleanupGuard>) {
    const STREAMS: usize = 32;
    let mut stage = Stage::start_with(label, |limits| {
        limits.max_devices = 1;
        limits.max_streams_per_device = STREAMS;
        limits.max_pending_operations = STREAMS;
        limits.max_pending_operations_per_owner = STREAMS;
    })
    .await;
    let key = stage.key.clone();
    let mut guards = Vec::new();
    for index in 0..STREAMS {
        let mut stream = stage
            .open_forwarded(&format!("forwarded-{index}"))
            .await
            .unwrap_or_else(|error| panic!("forwarded stream {index}: {error:?}"));
        stream.claim_admission();
        guards.push(stage.handle.echo_cleanup_guard(
            key.clone(),
            stream.stream_id,
            stream.operation_id.clone(),
            stream.place.take(),
            None,
        ));
    }
    let data = stage.data.carrier.clone();
    guards.push(
        stage
            .handle
            .data_cleanup_guard(data.clone(), stage.data.place.take()),
    );
    guards.push(
        stage
            .handle
            .control_cleanup_guard(key, stage.control_place.take()),
    );
    while let Ok(place) = stage.handle.cleanup_place(RelayError::StreamLimit) {
        let mut earlier = data.clone();
        earlier.connection_id = format!("candidate-{}", guards.len());
        guards.push(stage.handle.data_cleanup_guard(earlier, Some(place)));
    }
    // Two for each stream, four sockets, and the calls to be answered.
    assert_eq!(guards.len(), 3 * STREAMS + 4);
    (stage, guards)
}

#[tokio::test]
async fn the_ordering_predicate_can_fail() {
    // Permanent negative control.  If this ever passes with the record taken
    // after the unregister, the three assertions above prove nothing.
    let stage = Stage::start("closure-negative").await;
    let key = stage.key.clone();
    let mut cleanup = stage.handle.control_cleanup_guard(key.clone(), None);

    finish_control_task(
        &stage.handle,
        key.clone(),
        TaskClosureCause::PeerClosed,
        &mut cleanup,
    )
    .await;
    let ordered = stage.snapshot().await;
    let unregister = unregister_for(&ordered, &key, OwnerUnregisterKind::Session).clone();

    // Now record a second tuple deliberately *after* that unregister.
    stage.handle.record_task_closure(
        &TaskClosureScope {
            tenant_id: key.tenant_id,
            device_id: key.device_id,
            session_id: key.session_id.clone(),
            epoch: key.epoch,
            stream_id: None,
        },
        TaskClosureStage::Control,
        TaskClosureCause::ServerClose,
    );
    let after = stage.snapshot().await;
    let late = after
        .peer_fault_diagnostics
        .closures
        .iter()
        .find(|closure| closure.cause == TaskClosureCause::ServerClose)
        .expect("the late closure tuple was recorded");
    assert!(
        late.sequence > unregister.sequence,
        "a tuple recorded after the unregister must land on the far side of the same tombstone: \
         tuple {} vs unregister {}",
        late.sequence,
        unregister.sequence,
    );
    stage.shutdown().await;
}

#[derive(Debug)]
enum End {
    Revoked,
    PlannedStop,
    /// The same, and the exit never reads again.
    PlannedStopStuck,
    /// The same as a planned stop, and the exit sends this, which would end its
    /// socket at any other time.
    PlannedStopNoise(tokio_tungstenite::tungstenite::Message),
    /// A planned stop during which a background task panics.
    FaultWhileStopping,
    /// The relay stops by itself.
    Fault(Fault),
}

#[derive(Clone, Copy, Debug)]
enum Fault {
    /// A background task of the actor.
    Panic,
    /// Its list of cleanups.
    Overflow,
    /// A listener or the maintenance task, which stop the relay by the same
    /// token as a planned stop.
    Elsewhere,
}

type Exit = tokio_tungstenite::WebSocketStream<tokio::net::TcpStream>;

/// A socket between the relay and an exit, with the task that serves it.
/// Small kernel buffers, so that the relay's queue and not the kernel holds
/// what the exit doesn't read.
async fn data_socket() -> (
    super::masque::DeviceSocket,
    Exit,
    tokio::task::JoinHandle<()>,
) {
    use axum::{Router, extract::ws::WebSocketUpgrade, routing::any};
    use tokio::net::TcpSocket;

    const SMALL: u32 = 16 * 1024;
    let (socket_tx, mut socket_rx) = tokio::sync::mpsc::channel(1);
    let app = Router::new().route(
        "/",
        any(move |upgrade: WebSocketUpgrade| async move {
            upgrade
                .write_buffer_size(0)
                .on_upgrade(move |socket| async move {
                    let _ = socket_tx.send(socket).await;
                })
        }),
    );
    let listener = TcpSocket::new_v4().expect("socket");
    listener.set_send_buffer_size(SMALL).expect("send buffer");
    listener
        .bind("127.0.0.1:0".parse().expect("address"))
        .expect("bind");
    let listener = listener.listen(1).expect("listen");
    let address = listener.local_addr().expect("address");
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let client = TcpSocket::new_v4().expect("socket");
    client.set_recv_buffer_size(SMALL).expect("receive buffer");
    let client = client.connect(address).await.expect("connect");
    let (exit, _) = tokio_tungstenite::client_async(format!("ws://{address}/"), client)
        .await
        .expect("upgrade");
    let socket = socket_rx.recv().await.expect("the relay's side");
    let socket = super::masque::DeviceSocket::WebSocket(Box::new(socket));
    (socket, exit, server)
}

/// How many of `frames` reach an exit that reads nothing until its session
/// ends, how many its socket had not taken by then, and whether the socket
/// task ended by itself while the exit still read nothing.
async fn frames_after(end: End, frames: usize) -> (usize, usize, bool) {
    use futures_util::StreamExt as _;

    let mut stage = Stage::start("ended-writes").await;
    let (handle, key) = (stage.handle.clone(), stage.key.clone());
    let draining = stage.data.draining.clone();
    let (socket, mut exit, server) = data_socket().await;
    let mut served = tokio::spawn(super::serve_data(
        socket,
        stage.data,
        Arc::new(handle.clone()),
    ));

    let queued = handle
        .queue_data_for_test(key.clone(), vec![vec![7; 60 * 1024]; frames])
        .await;
    assert!(queued > 0);
    // Until the socket is blocked: the depth no longer changes.
    let mut waiting = queued;
    loop {
        tokio::time::sleep(Duration::from_millis(200)).await;
        let now = handle.queue_data_for_test(key.clone(), Vec::new()).await;
        if now == waiting {
            break;
        }
        waiting = now;
    }
    let budget = handle.queue_budget_for_test(key.clone()).await;
    let written = handle.queue_barrier_for_test(key.clone()).await;
    let forced = !matches!(end, End::PlannedStop | End::PlannedStopNoise(_));
    let faulty = matches!(end, End::FaultWhileStopping);
    if faulty {
        handle.fail_while_stopping_for_test().await;
    }
    let stopping = match end {
        End::Revoked => {
            stage
                .catalog
                .revoke_device(tenant_id(), device_id(), Utc::now())
                .await
                .expect("revoke the device");
            None
        }
        End::Fault(fault) => {
            match fault {
                Fault::Panic => handle.fail_for_test(true).await,
                Fault::Overflow => handle.fail_for_test(false).await,
                Fault::Elsewhere => handle.fail_elsewhere_for_test(),
            }
            None
        }
        End::PlannedStop
        | End::PlannedStopStuck
        | End::PlannedStopNoise(_)
        | End::FaultWhileStopping => {
            let handle = handle.clone();
            Some(tokio::spawn(async move { handle.shutdown().await }))
        }
    };
    timeout(BUDGET, async {
        while stage._control_rx.recv().await.is_some() {}
    })
    .await
    .expect("the relay ends the session");
    if let End::PlannedStopNoise(message) = &end {
        use futures_util::SinkExt as _;
        timeout(BUDGET, draining.cancelled())
            .await
            .expect("the planned stop starts draining");
        let sent = exit.send(message.clone()).await;
        sent.expect("the exit still writes");
    }
    let patience = match end {
        // Read the queued output as soon as the post-drain input is sent.
        // Holding it back can consume the relay's shared graceful deadline
        // and make the test about deadline expiry instead of unread input.
        End::PlannedStopNoise(_) => Duration::from_millis(1),
        End::PlannedStopStuck => Duration::from_secs(8),
        _ => Duration::from_secs(2),
    };
    let ended = match timeout(patience, &mut served).await {
        Ok(joined) => {
            joined.expect("the socket task ends in good order");
            assert_eq!(budget.current(), 0, "no frame keeps its room");
            true
        }
        Err(_) => false,
    };

    let mut received = 0;
    let _ = timeout(BUDGET, async {
        while let Some(Ok(message)) = exit.next().await {
            received += usize::from(message.is_binary());
        }
    })
    .await;
    server.abort();
    match stopping {
        Some(stopping) => {
            let stopped = stopping.await.expect("the stop is joined");
            assert_eq!(stopped.is_err(), faulty, "{stopped:?}");
        }
        // After a fault the stop reports it.
        None => drop(handle.shutdown().await),
    }
    // Nobody is told that frames were written that never were.
    assert_eq!(written.await.is_err(), forced, "{end:?}");
    (received, waiting, ended)
}

#[tokio::test]
async fn a_revoked_exit_gets_none_of_the_frames_still_queued() {
    const FRAMES: usize = 40;
    let (received, waiting, ended) = frames_after(End::Revoked, FRAMES).await;
    assert!(waiting > FRAMES / 2, "the test needs a queue: {waiting}");
    assert!(
        received <= FRAMES - waiting,
        "{waiting} of {FRAMES} frames were queued when the exit was revoked, and it got {received}"
    );
    assert!(ended, "a blocked write must not outlive the session");
}

/// What was queued then can be the last frames of calls that are done.
#[tokio::test]
async fn a_planned_stop_still_sends_what_was_queued() {
    const FRAMES: usize = 40;
    let (received, waiting, _) = frames_after(End::PlannedStop, FRAMES).await;
    assert!(waiting > FRAMES / 2, "the test needs a queue: {waiting}");
    assert_eq!(received, FRAMES, "{waiting} were queued at the stop");
}

/// Nothing that the exit says then counts, so nothing may cut it short.
#[tokio::test]
async fn a_planned_stop_sends_everything_whatever_the_exit_says_meanwhile() {
    const FRAMES: usize = 40;
    use tokio_tungstenite::tungstenite::Message;
    for says in [
        Message::Binary(vec![9; 60 * 1024].into()),
        Message::Text("not a data frame".into()),
        Message::Close(None),
    ] {
        let end = End::PlannedStopNoise(says.clone());
        let (received, waiting, _) = frames_after(end, FRAMES).await;
        assert!(waiting > FRAMES / 2, "the test needs a queue: {waiting}");
        assert_eq!(received, FRAMES, "{says:?}: {waiting} were queued");
    }
}

/// The sockets already drain when the fault shows up. It ends them all.
#[tokio::test]
async fn a_fault_during_a_planned_stop_ends_what_is_still_being_sent() {
    const FRAMES: usize = 40;
    let (received, waiting, ended) = frames_after(End::FaultWhileStopping, FRAMES).await;
    assert!(waiting > FRAMES / 2, "the test needs a queue: {waiting}");
    assert!(ended, "it went on until the stop's time limit");
    assert!(received <= FRAMES - waiting, "{received} of {FRAMES}");
}

/// But not for ever: a stop has a time limit, and an exit that reads nothing
/// is broken off at it.
#[tokio::test]
async fn a_planned_stop_does_not_wait_for_an_exit_that_reads_nothing() {
    const FRAMES: usize = 40;
    let (received, waiting, ended) = frames_after(End::PlannedStopStuck, FRAMES).await;
    assert!(waiting > FRAMES / 2, "the test needs a queue: {waiting}");
    assert!(ended, "the socket task outlived the stop");
    assert!(received <= FRAMES - waiting, "{received} of {FRAMES}");
}

/// Only a stop that was asked for may still write. A relay that is at fault
/// closes with the same words, but its queue is not to be trusted.
#[tokio::test]
async fn a_relay_that_stops_because_of_a_fault_sends_nothing_queued() {
    const FRAMES: usize = 40;
    for fault in [Fault::Panic, Fault::Overflow, Fault::Elsewhere] {
        let (received, waiting, ended) = frames_after(End::Fault(fault), FRAMES).await;
        assert!(waiting > FRAMES / 2, "the test needs a queue: {waiting}");
        assert!(
            received <= FRAMES - waiting,
            "{fault:?}: {waiting} of {FRAMES} frames were queued, and {received} arrived"
        );
        assert!(ended, "a blocked write must not outlive the session");
    }
}

/// The task of a quiet socket holds only its wait. That wait must still hear
/// everything, each time the socket has gone quiet again.
#[tokio::test]
async fn a_socket_that_has_gone_quiet_still_sends_answers_and_ends() {
    use futures_util::{SinkExt as _, StreamExt as _};
    use tokio_tungstenite::tungstenite::Message;

    let mut stage = Stage::start("quiet-socket").await;
    let (handle, key) = (stage.handle.clone(), stage.key.clone());
    let (socket, mut exit, server) = data_socket().await;
    let mut served = tokio::spawn(super::serve_data(
        socket,
        stage.data,
        Arc::new(handle.clone()),
    ));
    let quiet = super::DATA_QUIET_AFTER * 2 + Duration::from_millis(100);
    for round in 0..3_u8 {
        tokio::time::sleep(quiet).await;
        let queued = handle
            .queue_data_for_test(key.clone(), vec![vec![round; 100]])
            .await;
        assert!(queued <= 1);
        let sent = timeout(BUDGET, exit.next()).await.expect("a frame in time");
        assert_eq!(
            sent.expect("open").expect("frame").into_data()[..],
            [round; 100]
        );

        tokio::time::sleep(quiet).await;
        exit.send(Message::Ping(vec![round].into()))
            .await
            .expect("ping");
        let answer = timeout(BUDGET, exit.next()).await.expect("a pong in time");
        assert_eq!(
            answer.expect("open").expect("pong"),
            Message::Pong(vec![round].into())
        );
    }
    tokio::time::sleep(quiet).await;
    let revoked = std::time::Instant::now();
    stage
        .catalog
        .revoke_device(tenant_id(), device_id(), Utc::now())
        .await
        .expect("revoke the device");
    timeout(BUDGET, async {
        while stage._control_rx.recv().await.is_some() {}
    })
    .await
    .expect("the relay ends the session");
    timeout(Duration::from_secs(2), &mut served)
        .await
        .unwrap_or_else(|_| panic!("still open {:?} after the revocation", revoked.elapsed()))
        .expect("the socket task ends in good order");
    server.abort();
    let _ = handle.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn one_idle_check_releases_a_short_data_burst_but_keeps_ongoing_work() {
    use super::{DATA_QUIET_AFTER, DataActivity};
    use tokio::time::{Instant, advance};

    let start = Instant::now();
    let mut burst = DataActivity::new();
    assert!(burst.quiet());
    burst.record();
    advance(Duration::from_millis(80)).await;
    burst.record();
    assert!(!burst.quiet());
    burst.check().await;
    assert!(burst.quiet());
    assert!(start.elapsed() >= DATA_QUIET_AFTER + Duration::from_millis(80));
    assert!(start.elapsed() < DATA_QUIET_AFTER * 2);

    let mut continuous = DataActivity::new();
    continuous.record();
    for _ in 0..3 {
        advance(Duration::from_millis(300)).await;
        continuous.record();
        continuous.check().await;
        assert!(!continuous.quiet());
    }
    continuous.check().await;
    assert!(continuous.quiet());
}

/// A quiet socket's saving is lost without a sound when its task never leaves
/// its busy half again, and a socket with work must not go to and fro.
#[tokio::test]
async fn a_socket_goes_quiet_after_its_work_and_not_during_it() {
    use futures_util::{SinkExt as _, StreamExt as _};
    use tokio_tungstenite::tungstenite::Message;

    let times_quiet = || super::TIMES_QUIET.with(std::cell::Cell::get);
    let stage = Stage::start("goes-quiet").await;
    let (handle, key) = (stage.handle.clone(), stage.key.clone());
    let (socket, mut exit, server) = data_socket().await;
    let served = tokio::spawn(super::serve_data(
        socket,
        stage.data,
        Arc::new(handle.clone()),
    ));
    let quiet = super::DATA_QUIET_AFTER * 2 + Duration::from_millis(200);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(times_quiet(), 1, "a new socket starts quiet");
    for round in 1..=2_u8 {
        // Work for longer than it takes to go quiet.
        for _ in 0..15 {
            let queued = handle
                .queue_data_for_test(key.clone(), vec![vec![round; 100]])
                .await;
            assert!(queued <= 1);
            let sent = timeout(BUDGET, exit.next()).await.expect("a frame in time");
            assert!(sent.expect("open").expect("frame").is_binary());
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(times_quiet(), usize::from(round), "quiet during its work");
        tokio::time::sleep(quiet).await;
        assert_eq!(times_quiet(), usize::from(round) + 1, "still busy");
    }
    // A Ping is answered without a busy half second after it.
    exit.send(Message::Ping(vec![7].into()))
        .await
        .expect("ping");
    let answer = timeout(BUDGET, exit.next()).await.expect("a pong in time");
    assert!(answer.expect("open").expect("pong").is_pong());
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(times_quiet(), 4, "a Ping keeps the socket busy");
    served.abort();
    server.abort();
    let _ = handle.shutdown().await;
}

/// 20,000 exits hold 20,000 of each. What a read or a write needs belongs in
/// the future that is made for it.
#[tokio::test]
async fn the_task_of_a_quiet_data_socket_stays_small() {
    let stage = Stage::start("quiet-size").await;
    let (socket, _exit, server) = data_socket().await;
    let handle = Arc::new(stage.handle.clone());
    let task = size_of_val(&super::serve_data(socket, stage.data, handle));
    assert!(task <= 800, "the data socket's task has {task} bytes");
    server.abort();
}

async fn opened_echo(stage: &mut Stage) -> crate::actor::ConsumerStreamRegistration {
    let consumer = AuthenticatedConsumer {
        tenant_id: tenant_id(),
        principal_id: user_id(),
    };
    let now = Utc::now();
    let grant = stage
        .catalog
        .authorize(&consumer, device_id(), service_id(), now, now)
        .await
        .expect("authorize consumer")
        .expect("grant snapshot");
    let expires = now + ChronoDuration::minutes(1);
    let (handle, key) = (stage.handle.clone(), stage.key.clone());
    let stream = handle
        .open_echo_stream(consumer, device_id(), service_id(), grant, expires)
        .await
        .expect("open consumer stream");
    let open = loop {
        let Some(crate::actor::ControlOutbound::Text(mut text)) = stage._control_rx.recv().await
        else {
            panic!("the control queue ended");
        };
        let message = wire::parse_control(text.as_bytes()).expect("control");
        text.release();
        if let ControlMessage::Open(open) = message {
            break open;
        }
    };
    let opened = tunnel_protocol::Opened::new(
        "echo-opened".to_owned(),
        open.message_id,
        key.session_id.clone(),
        key.epoch,
        stream.stream_id,
        stream.operation_id.clone(),
        open.initial_receive_window,
        open.initial_send_window,
    );
    handle
        .inbound_control(key.clone(), ControlMessage::Opened(opened))
        .await
        .expect("opened");

    stream
}

async fn parked_consumer_write(expected: TaskClosureCause) {
    use futures_util::SinkExt as _;
    use tokio_tungstenite::tungstenite::Message;

    let mut stage = Stage::start("parked-consumer").await;
    let mut registration = opened_echo(&mut stage).await;
    let closed = registration.closed.clone();
    let mut cleanup = stage.handle.echo_cleanup_guard(
        stage.key.clone(),
        registration.stream_id,
        registration.operation_id.clone(),
        registration.place.take(),
        None,
    );
    registration.claim_admission();
    let (socket, mut client, server) = data_socket().await;
    let super::masque::DeviceSocket::WebSocket(mut socket) = socket else {
        unreachable!();
    };
    let handle = stage.handle.clone();
    let task = tokio::spawn(async move {
        super::consumer::handle_consumer_stream(
            &mut socket,
            &handle,
            Arc::new(registration),
            &mut cleanup,
            device_id(),
            service_id(),
            Utc::now() + ChronoDuration::seconds(5),
        )
        .await;
    });
    client
        .send(Message::Binary(vec![0, 0, 0, 1, 42].into()))
        .await
        .expect("write record");
    // OPENED admits the stream. Without a confirmation of authority the
    // actor parks the framed record and cannot emit it to the device.
    timeout(BUDGET, async {
        loop {
            let snapshot = stage.snapshot().await;
            let stream = &snapshot.sessions[0].streams[0];
            assert_eq!(stream.last_emitted_relay_to_connector, 0);
            if stream.queue_bytes == 5 {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("parked record");
    assert!(!task.is_finished());
    if expected == TaskClosureCause::Expired {
        tokio::time::pause();
        tokio::time::advance(BUDGET + Duration::from_millis(1)).await;
        tokio::time::resume();
    } else {
        closed.cancel();
    }
    timeout(BUDGET, task)
        .await
        .expect("consumer stopped")
        .expect("task");
    let snapshot = stage.snapshot().await;
    let closure = closure_for(&snapshot, &stage.key, TaskClosureStage::ConsumerStream);
    assert_eq!(closure.cause, expected);
    let unregister = unregister_for(&snapshot, &stage.key, OwnerUnregisterKind::ConsumerStream);
    assert_sequenced_before(closure, unregister, "parked consumer");
    server.abort();
    stage.shutdown().await;
}

#[tokio::test]
async fn a_local_parked_consumer_write_ends_on_authorization_expiry() {
    parked_consumer_write(TaskClosureCause::Expired).await;
}

#[tokio::test]
async fn a_local_parked_consumer_write_ends_on_stream_closure() {
    parked_consumer_write(TaskClosureCause::StreamClosed).await;
}

/// Rows of frames that arrive together are cut by how many frames and bytes
/// one command may hold, and by whatever else the exit says in between.
/// Neither loses a frame, turns two around or holds up what follows them.
#[tokio::test]
async fn frames_that_arrive_together_keep_their_order_around_a_ping_and_a_close() {
    use futures_util::{SinkExt as _, StreamExt as _};
    use tokio_tungstenite::tungstenite::Message;
    use tunnel_protocol::{Frame, FrameKind};

    let mut stage = Stage::start("frames-together").await;
    let stream = opened_echo(&mut stage).await;
    let (handle, key) = (stage.handle.clone(), stage.key.clone());
    let generation = stage.data.carrier.generation;
    let (socket, mut exit, server) = data_socket().await;
    let served = tokio::spawn(super::serve_data(
        socket,
        stage.data,
        Arc::new(handle.clone()),
    ));
    // One response record that never becomes whole: its length, and then a
    // few bytes in each of many frames.
    let mut sequence = 0;
    let mut frame = |payload: Vec<u8>| {
        sequence += 1;
        let frame = Frame::data(
            key.epoch,
            generation,
            stream.stream_id,
            sequence,
            0,
            payload,
        );
        Message::Binary(frame.encode().expect("frame").into())
    };
    let mut row = vec![frame(60_000_u32.to_be_bytes().to_vec())];
    row.extend((0..40).map(|byte| frame(vec![byte; 3])));
    row.push(Message::Ping(vec![1].into()));
    // Together more bytes than one command may hold.
    row.extend((0..3).map(|byte| frame(vec![byte; 12_000])));
    row.extend((0..5).map(|byte| frame(vec![byte; 3])));
    row.push(Message::Ping(vec![2].into()));
    row.push(frame(vec![9; 3]));
    let last = 50;
    for message in row {
        exit.feed(message).await.expect("write");
    }
    exit.flush().await.expect("one write");
    let (mut acked, mut pongs) = (0, Vec::new());
    timeout(BUDGET, async {
        while acked < last || pongs.len() < 2 {
            match exit.next().await.expect("open").expect("message") {
                Message::Binary(bytes) => {
                    let reply = Frame::decode(&bytes).expect("frame");
                    if reply.kind == FrameKind::Ack {
                        assert!(reply.ack >= acked, "an ACK never goes back");
                        acked = reply.ack;
                    }
                }
                Message::Pong(payload) => pongs.push(payload[0]),
                other => panic!("unexpected {other:?}"),
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("got ACK {acked} and pongs {pongs:?}"));
    assert_eq!((acked, pongs), (last, vec![1, 2]));

    // The end of the socket right behind frames is seen, and seen as that.
    exit.feed(frame(vec![9; 3])).await.expect("write");
    exit.feed(frame(vec![9; 3])).await.expect("write");
    exit.send(Message::Close(None)).await.expect("close");
    timeout(BUDGET, served)
        .await
        .expect("the socket task ends")
        .expect("in good order");
    server.abort();
    let snapshot = timeout(BUDGET, handle.snapshot())
        .await
        .expect("snapshot within its bound")
        .expect("relay snapshot");
    let closure = closure_for(&snapshot, &key, TaskClosureStage::Data);
    assert_eq!(closure.cause, TaskClosureCause::PeerClosed);
    let _ = handle.shutdown().await;
}
