//! Proxy calls that waited for a slot and then found that the exit takes no
//! new call for a moment (task row M6-C862), for exits on this relay. The
//! peer route has its own tests in `peer_exit_wait_tests`.
//!
//! The relay, its proxy route and its owner actor are real. The test is the
//! exit: it reads the control queue and refuses each OPEN that arrives, so an
//! answer of `DEVICE_REJECTED` proves that the OPEN was sent. All data is
//! synthetic.

use std::time::Duration;

use chrono::{Duration as ChronoDuration, Utc};
use tokio::{
    io::AsyncWriteExt,
    net::TcpStream,
    sync::mpsc,
    task::JoinHandle,
    time::{Instant, timeout},
};
use tunnel_catalog::{
    AuthenticatedConsumer, Catalog, CatalogFixture, CredentialRecord, MemoryCatalog, ServiceSpec,
};
use tunnel_protocol::{ControlMessage, Hello, Open, Rejected};
use uuid::Uuid;

use super::{
    OwnerScope,
    exit_wait::WaitOutcome,
    exit_wait_tests::{BUDGET, Stage, assert_refused, read, seed},
    wire,
};
use crate::{
    actor::{ControlOutbound, DataOutbound, HttpOpening, HttpRoute, RelayHandle, SessionKey},
    body_zstd::StreamOutcome,
    config::RelayLimits,
    runtime::RotationFreezeHoldSnapshot,
};

/// Long enough to see that nothing more happens.
const QUIET: Duration = Duration::from_millis(150);

/// The test's end of one connected exit.
pub(super) struct Exit {
    handle: RelayHandle,
    pub(super) key: SessionKey,
    control: mpsc::Receiver<ControlOutbound>,
    // Held so the data carrier stays live.
    _data: mpsc::Receiver<DataOutbound>,
}

impl Exit {
    async fn connect(stage: &Stage, device: Uuid) -> Self {
        Self::connect_to(&stage.handle, &stage.catalog, stage.tenant, device).await
    }

    pub(super) async fn connect_to(
        handle: &RelayHandle,
        catalog: &MemoryCatalog,
        tenant: Uuid,
        device: Uuid,
    ) -> Self {
        let spki = device.simple().to_string().repeat(2);
        let now = Utc::now();
        // An exit that connects again has one already.
        let known = catalog.resolve_device(&spki, now).await;
        if known.expect("resolve device").is_none() {
            catalog
                .seed_fixture(&CatalogFixture {
                    credentials: vec![CredentialRecord {
                        tenant_id: tenant,
                        device_id: device,
                        credential_id: Uuid::new_v4(),
                        spki_fingerprint: spki.clone(),
                        serial: None,
                        not_before: now - ChronoDuration::seconds(1),
                        expires_at: now + ChronoDuration::minutes(5),
                        revoked_at: None,
                        active: true,
                    }],
                    ..CatalogFixture::default()
                })
                .await
                .expect("seed the credential");
        }
        let identity = || async {
            let found = catalog.resolve_device(&spki, Utc::now()).await;
            found.expect("resolve device").expect("device identity")
        };
        let mut hello = Hello::new("exit-wait-hello", device.to_string(), 1, 0);
        hello.features = vec![
            wire::M1_PROFILE_FEATURE.to_owned(),
            wire::ORDERED_ROTATION_FEATURE.to_owned(),
            "echo".to_owned(),
            // Selected only when the relay's own switch is on.
            tunnel_protocol::HTTP_BODY_ZSTD_FEATURE.to_owned(),
        ];
        let control = handle
            .register_forwarded_control(identity().await, spki.clone(), hello)
            .await
            .expect("admit the control session");
        let welcome = wire::parse_control(control.welcome.as_bytes()).expect("WELCOME");
        let ControlMessage::Welcome(welcome) = welcome else {
            panic!("unexpected answer: {welcome:?}");
        };
        let data = handle
            .attach_forwarded_data(identity().await, spki.clone(), welcome.attachment_ticket)
            .await
            .expect("attach the data carrier");
        Self {
            handle: handle.clone(),
            key: control.key,
            control: control.rx,
            _data: data.rx,
        }
    }

    /// The next OPEN the owner sends within this time.
    pub(super) async fn open_within(&mut self, time: Duration) -> Option<Open> {
        timeout(time, async {
            loop {
                let ControlOutbound::Text(text) = self.control.recv().await.expect("control")
                else {
                    continue;
                };
                let (text, mut charge) = text.into_parts();
                charge.release();
                if let ControlMessage::Open(open) =
                    wire::parse_control(text.as_bytes()).expect("control message")
                {
                    return open;
                }
            }
        })
        .await
        .ok()
    }

    /// Refuse the next OPEN, so that its call ends with `DEVICE_REJECTED`, and
    /// return it.
    pub(super) async fn answer_open(&mut self) -> Open {
        let open = self.open_within(BUDGET).await.expect("an OPEN");
        let refusal = tunnel_protocol::open_refusal::EXPORT_NOT_ALLOWLISTED;
        let rejected = Rejected::new(
            "exit-wait-refusal",
            open.message_id.clone(),
            self.key.session_id.clone(),
            self.key.epoch,
            open.stream_id,
            open.operation_id.clone(),
            refusal.code(),
            refusal.reason(),
        );
        self.handle
            .inbound_control(self.key.clone(), ControlMessage::Rejected(rejected))
            .await
            .expect("deliver the refusal");
        open
    }
}

/// `slots` request slots on the exit, all held by the test, and one exit. The
/// relay and the exit allow BODY_ZSTD records, so the service decides.
async fn stage(slots: usize, wait: Duration) -> (Stage, Exit) {
    let stage = Stage::with_limits(RelayLimits {
        max_pending_operations: 32,
        max_pending_operations_per_owner: slots,
        max_waiting_per_exit: Some(32),
        max_exit_wait: Some(wait),
        http_body_zstd: true,
        ..RelayLimits::default()
    })
    .await;
    let exit = Exit::connect(&stage, stage.device).await;
    (stage, exit)
}

/// Nine slots come free in a freeze. The owner holds eight OPENs. The ninth
/// call must keep its slot, or the refusals run through the whole queue.
#[tokio::test]
async fn a_freeze_does_not_empty_the_queue_of_a_full_exit() {
    const CALLS: usize = 12;
    let (mut stage, mut exit) = stage(9, Duration::from_secs(5)).await;
    let calls = stage.waiting(CALLS).await;
    stage
        .handle
        .enter_rotation_freeze_for_test(exit.key.clone())
        .await;
    stage.held.clear();
    let hold = timeout(BUDGET, async {
        loop {
            let snapshot = stage.handle.snapshot().await.expect("snapshot");
            let hold = snapshot.rotation_freeze_hold;
            if hold.refused_hold_full > 0 {
                return hold;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the hold fills");
    assert_eq!(hold.currently_held, 8);
    tokio::time::sleep(QUIET).await;
    let snapshot = stage.handle.snapshot().await.expect("snapshot");
    assert_eq!(snapshot.rotation_freeze_hold.refused_hold_full, 1);
    assert_eq!(stage.scoped.waiting().await, CALLS - 9);
    assert!(calls.iter().all(|call| !call.is_finished()));

    stage
        .handle
        .leave_rotation_freeze_for_test(exit.key.clone())
        .await;
    for _ in 0..CALLS {
        exit.answer_open().await;
    }
    for call in calls {
        let reply = call.await.expect("an answer");
        assert_refused(&reply, 503, "DEVICE_REJECTED", "");
    }
    assert!(exit.open_within(QUIET).await.is_none(), "one OPEN each");
    stage
        .assert_nothing_is_held(&[(WaitOutcome::Admitted, CALLS as u64)])
        .await;
}

/// The owner holds no OPEN in a data recovery. Each call that has a slot
/// waits for the end of the recovery, and the others keep their places.
#[tokio::test]
async fn a_recovery_does_not_empty_the_queue_of_a_full_exit() {
    const CALLS: usize = 5;
    let (mut stage, mut exit) = stage(2, Duration::from_secs(5)).await;
    let calls = stage.waiting(CALLS).await;
    let carrier = stage.handle.take_carrier_for_test(exit.key.clone()).await;
    stage.held.clear();
    stage.until_waiting(CALLS - 2).await;
    tokio::time::sleep(QUIET).await;
    assert_eq!(stage.scoped.waiting().await, CALLS - 2);
    assert!(calls.iter().all(|call| !call.is_finished()));

    let returned = Instant::now();
    stage
        .handle
        .return_carrier_for_test(exit.key.clone(), carrier)
        .await;
    for _ in 0..CALLS {
        exit.answer_open().await;
    }
    // The end of the recovery wakes the calls. They do not poll for it.
    assert!(returned.elapsed() < Duration::from_secs(3));
    for call in calls {
        let reply = call.await.expect("an answer");
        assert_refused(&reply, 503, "DEVICE_REJECTED", "");
    }
    stage
        .assert_nothing_is_held(&[(WaitOutcome::Admitted, CALLS as u64)])
        .await;
}

#[tokio::test]
async fn a_grant_withdrawn_while_the_exit_recovers_stops_the_call() {
    let (mut stage, mut exit) = stage(1, Duration::from_secs(5)).await;
    let call = stage.waiting(1).await.remove(0);
    let carrier = stage.handle.take_carrier_for_test(exit.key.clone()).await;
    stage.held.clear();
    stage.until_waiting(0).await;
    tokio::time::sleep(QUIET).await;
    assert!(!call.is_finished(), "the call keeps its slot and waits");
    stage
        .catalog
        .revoke_grant(
            stage.tenant,
            stage.user,
            stage.device,
            stage.service,
            Utc::now(),
        )
        .await
        .expect("revoke");
    stage
        .handle
        .return_carrier_for_test(exit.key.clone(), carrier)
        .await;
    let (status, body) = call.await.expect("an answer");
    assert!(matches!(status, 403 | 404), "{status} {body}");
    assert!(exit.open_within(QUIET).await.is_none(), "no OPEN was sent");
    stage
        .assert_nothing_is_held(&[(WaitOutcome::AccessWithdrawn, 1)])
        .await;
}

#[tokio::test]
async fn a_caller_that_leaves_while_the_exit_recovers_gives_its_slot_back() {
    let (mut stage, mut exit) = stage(1, Duration::from_secs(5)).await;
    let gone = stage.connect().await;
    stage.until_waiting(1).await;
    let carrier = stage.handle.take_carrier_for_test(exit.key.clone()).await;
    stage.held.clear();
    stage.until_waiting(0).await;
    tokio::time::sleep(QUIET).await;
    let totals = stage.diagnostics.exit_waits().totals();
    assert_eq!(totals.current, 1, "the call still waits");
    drop(gone);
    let scope = OwnerScope::new(stage.tenant, stage.device);
    let slot = timeout(BUDGET, async {
        loop {
            if let Some(slot) = stage.scoped.try_acquire(scope, Uuid::nil()).await {
                return slot;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the slot comes back before the wait would end");
    stage.held.push(slot);
    stage
        .handle
        .return_carrier_for_test(exit.key.clone(), carrier)
        .await;
    assert!(exit.open_within(QUIET).await.is_none(), "no OPEN was sent");
    stage
        .assert_nothing_is_held(&[(WaitOutcome::CallerLeft, 1)])
        .await;
}

#[tokio::test]
async fn a_recovery_longer_than_the_wait_ends_with_its_own_outcome() {
    let wait = Duration::from_millis(800);
    let (mut stage, mut exit) = stage(1, wait).await;
    let started = Instant::now();
    let call = stage.waiting(1).await.remove(0);
    let _carrier = stage.handle.take_carrier_for_test(exit.key.clone()).await;
    stage.held.clear();
    let reply = call.await.expect("an answer");
    assert!(started.elapsed() >= wait, "it waits its time");
    assert!(started.elapsed() < wait * 3, "and no longer");
    assert_refused(&reply, 503, "PEER_UNAVAILABLE", "not ready");
    assert_eq!(reply.1["retryable"], true);
    assert!(exit.open_within(QUIET).await.is_none(), "no OPEN was sent");
    stage
        .assert_nothing_is_held(&[(WaitOutcome::ExitNotReady, 1)])
        .await;
}

/// A submitted OPEN may already be in the actor's freeze hold when the
/// dispatch deadline wins. The ingress cannot assert a definite refusal.
/// Releasing the freeze afterwards must not deliver the cancelled OPEN.
#[cfg(feature = "rolling-update")]
#[tokio::test]
async fn dispatch_deadline_during_a_freeze_is_ambiguous_and_never_replays() {
    let (mut stage, mut exit) = stage(1, Duration::from_millis(800)).await;
    let call = stage.waiting(1).await.remove(0);
    stage
        .handle
        .enter_rotation_freeze_for_test(exit.key.clone())
        .await;
    stage.held.clear();
    let (status, body) = call.await.expect("an answer");
    let error = body.get("error").unwrap_or(&body);
    assert_eq!(status, 503);
    assert_eq!(error["code"], "REVERSE_CHANNEL_INTERRUPTED");
    assert_eq!(error["execution"], "unknown");
    assert!(error["retryable"].as_bool() != Some(true));
    stage
        .handle
        .leave_rotation_freeze_for_test(exit.key.clone())
        .await;
    assert!(exit.open_within(QUIET).await.is_none(), "no OPEN was sent");
    let snapshot = stage.handle.snapshot().await.expect("snapshot");
    assert_eq!(snapshot.rotation_freeze_hold.held, 1);
    assert_eq!(snapshot.rotation_freeze_hold.currently_held, 0);
    stage
        .assert_nothing_is_held(&[(WaitOutcome::Unavailable, 1)])
        .await;
}

/// Let the actor's 1.5s hold return its explicit refusal before a rolling
/// dispatch deadline. The call must not be held a second time.
#[tokio::test]
async fn a_freeze_longer_than_the_wait_ends_with_the_freeze_answer() {
    let wait = if crate::relay_beacon::ROLLING_UPDATE {
        Duration::from_millis(2500)
    } else {
        Duration::from_millis(800)
    };
    let (mut stage, mut exit) = stage(1, wait).await;
    let call = stage.waiting(1).await.remove(0);
    stage
        .handle
        .enter_rotation_freeze_for_test(exit.key.clone())
        .await;
    stage.held.clear();
    let reply = call.await.expect("an answer");
    assert_refused(&reply, 503, "ROTATION_FREEZE", "rotation is in progress");
    let snapshot = stage.handle.snapshot().await.expect("snapshot");
    assert_eq!(snapshot.rotation_freeze_hold.held, 1);
    assert!(exit.open_within(QUIET).await.is_none(), "no OPEN was sent");
    stage
        .assert_nothing_is_held(&[(WaitOutcome::ExitNotReady, 1)])
        .await;
}

/// Only a call that waited tries again. Others get the answer at once.
#[tokio::test]
async fn a_call_that_did_not_wait_is_refused_at_once() {
    let (mut stage, exit) = stage(1, Duration::from_secs(5)).await;
    let _carrier = stage.handle.take_carrier_for_test(exit.key.clone()).await;
    stage.held.clear();
    let started = Instant::now();
    let reply = stage.call().await.await.expect("an answer");
    assert!(started.elapsed() < Duration::from_secs(4));
    assert_refused(&reply, 503, "PEER_UNAVAILABLE", "not ready");
    stage.assert_nothing_is_held(&[]).await;
}

/// The exit that freed the slot loses its data connection just before the
/// OPEN. The other exit of the group has room, so the call goes there.
#[tokio::test]
async fn a_group_call_moves_to_another_exit_when_its_exit_recovers() {
    let (mut stage, mut first) = stage(1, Duration::from_secs(5)).await;
    let [second, group] = [Uuid::new_v4(), Uuid::new_v4()];
    seed(
        &stage.catalog,
        super::exit_wait_tests::SUBJECT,
        stage.tenant,
        stage.user,
        second,
        stage.service,
    )
    .await;
    let member = |device_id| ServiceSpec {
        tenant_id: stage.tenant,
        device_id,
        service_id: stage.service,
        service_type: crate::HTTP_FORWARD_SERVICE_TYPE.to_owned(),
        display_name: "exit-wait group".to_owned(),
        capabilities: super::exit_node_group::group_capabilities(
            group,
            super::exit_node_group::Ask::Http,
        )[0]
        .clone(),
        version: 2,
        active: true,
    };
    stage
        .catalog
        .seed_fixture(&CatalogFixture {
            services: vec![member(stage.device), member(second)],
            ..CatalogFixture::default()
        })
        .await
        .expect("seed the group");
    let mut other = Exit::connect(&stage, second).await;
    let scope = OwnerScope::new(stage.tenant, second);
    let slot = stage
        .scoped
        .try_acquire(scope, Uuid::nil())
        .await
        .expect("a free slot");

    let mut socket = TcpStream::connect(stage.address).await.expect("connect");
    let request = format!(
        "GET /exit-wait HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\
         Authorization: {}\r\nx-exit-node-group-id: {group}\r\nx-service-id: {}\r\n\r\n",
        stage.authorization, stage.service
    );
    socket.write_all(request.as_bytes()).await.expect("write");
    stage.until_waiting(1).await;
    // The check after the wait passes. The exact grant read is held.
    stage.gate.hold_after(stage.tenant, 1);
    stage.held.clear();
    stage.gate.until_held(1).await;
    let _carrier = stage.handle.take_carrier_for_test(first.key.clone()).await;
    drop(slot);
    stage.gate.release(stage.tenant);

    other.answer_open().await;
    let reply = read(socket).await;
    assert_refused(&reply, 503, "DEVICE_REJECTED", "");
    assert!(first.open_within(QUIET).await.is_none(), "one OPEN only");
    stage
        .assert_nothing_is_held(&[(WaitOutcome::Admitted, 1)])
        .await;
}

/// Write the service again, allowing or refusing BODY_ZSTD records.
async fn seed_service(stage: &Stage, body_zstd: bool) {
    stage
        .catalog
        .seed_fixture(&CatalogFixture {
            services: vec![ServiceSpec {
                tenant_id: stage.tenant,
                device_id: stage.device,
                service_id: stage.service,
                service_type: crate::HTTP_FORWARD_SERVICE_TYPE.to_owned(),
                display_name: "exit-wait zstd".to_owned(),
                capabilities: serde_json::json!({
                    "operations": [crate::HTTP_FORWARD_OPERATION],
                    (crate::HTTP_FORWARD_PROFILE_CAPABILITY):
                        tunnel_http_forward::proxy::PROFILE_ID,
                    (crate::service_capabilities::HTTP_BODY_ZSTD_CAPABILITY): body_zstd,
                }),
                version: 2,
                active: true,
            }],
            ..CatalogFixture::default()
        })
        .await
        .expect("seed the service");
}

async fn until_hold(stage: &Stage, reached: impl Fn(&RotationFreezeHoldSnapshot) -> bool) {
    timeout(BUDGET, async {
        loop {
            let snapshot = stage.handle.snapshot().await.expect("snapshot");
            if reached(&snapshot.rotation_freeze_hold) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the expected hold");
}

/// Take all eight places that the owner has for new OPENs in a freeze, so
/// that it refuses the next call at once.
async fn fill_hold(stage: &Stage) -> Vec<JoinHandle<()>> {
    let consumer = AuthenticatedConsumer {
        tenant_id: stage.tenant,
        principal_id: stage.user,
    };
    let (device, service) = (stage.device, stage.service);
    let now = Utc::now();
    let grant = stage
        .catalog
        .authorize(&consumer, device, service, now, now)
        .await
        .expect("read the grant")
        .expect("a grant");
    let held = (0..8)
        .map(|index| {
            let handle = stage.handle.clone();
            let (consumer, grant) = (consumer.clone(), grant.clone());
            tokio::spawn(async move {
                let route =
                    HttpRoute::Forwarded(format!("held-{index}"), HttpOpening::Ordinary, None);
                let expires = Utc::now() + ChronoDuration::minutes(1);
                let _ = handle
                    .open_http_stream(consumer, device, service, grant, expires, route, false)
                    .await;
            })
        })
        .collect();
    until_hold(stage, |hold| hold.currently_held == 8).await;
    held
}

/// One call waits, is refused in a freeze and opens after it. The service has
/// its opt-in or not `before` the refusal, and `after` it. Only the second
/// may decide, because the call reads the service again.
async fn call_opens_after_a_freeze(before: bool, after: bool) {
    let (mut stage, mut exit) = stage(1, Duration::from_secs(5)).await;
    seed_service(&stage, before).await;
    let call = stage.waiting(1).await.remove(0);
    stage
        .handle
        .enter_rotation_freeze_for_test(exit.key.clone())
        .await;
    let held = fill_hold(&stage).await;
    stage.held.clear();
    until_hold(&stage, |hold| hold.refused_hold_full == 1).await;
    seed_service(&stage, after).await;
    // The held OPENs lose their callers, so only the call is left.
    for other in held {
        other.abort();
        let _ = other.await;
    }
    stage
        .handle
        .leave_rotation_freeze_for_test(exit.key.clone())
        .await;

    let open = exit.answer_open().await;
    let marker = open.metadata.get(tunnel_protocol::HTTP_BODY_ZSTD_KEY);
    assert_eq!(
        marker.map(String::as_str),
        after.then_some(tunnel_protocol::HTTP_BODY_ZSTD_V1)
    );
    let reply = call.await.expect("an answer");
    assert_refused(&reply, 503, "DEVICE_REJECTED", "");

    let diagnostics = stage.diagnostics.clone();
    stage
        .assert_nothing_is_held(&[(WaitOutcome::Admitted, 1)])
        .await;
    // The refused try counts nothing.
    let expected = if after {
        StreamOutcome::Selected
    } else {
        StreamOutcome::NotAllowed
    };
    assert_eq!(
        diagnostics.body_zstd().totals().streams,
        StreamOutcome::ALL.map(|outcome| u64::from(outcome == expected))
    );
    // The relay's own end of the stream agrees with the marker.
    let exchanges = diagnostics.snapshot(&Default::default()).exchanges;
    let labels: Vec<_> = exchanges.iter().map(|record| record.body_zstd).collect();
    assert_eq!(labels, [if after { "on" } else { "off" }]);
}

#[tokio::test]
async fn a_call_refused_in_a_freeze_still_opens_with_zstd_bodies() {
    call_opens_after_a_freeze(true, true).await;
}

#[tokio::test]
async fn a_call_refused_in_a_freeze_opens_plain_when_the_record_refuses() {
    call_opens_after_a_freeze(false, false).await;
}

#[tokio::test]
async fn a_record_that_refuses_during_a_freeze_opens_the_call_plain() {
    call_opens_after_a_freeze(true, false).await;
}
