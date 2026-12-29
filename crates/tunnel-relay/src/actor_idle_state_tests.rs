//! AU-IDLE-STATE-01. Only the session and its two live, drained writer
//! channels enter the drop interval. No transport or socket buffers exist.
//! Run the isolated meter with tests/measure-idle-session.sh.

use super::*;
use crate::actor::{
    Command, DeviceScope, DeviceSession, DispatchRequest, EchoOutcome, IssuedMap, M2Stream,
    PendingEcho, RelaySnapshot, RotationRuntime, UnaryTombstone, UserSessionScope,
    stream_identity_tests,
};
use std::{collections::HashMap, hint::black_box, mem::size_of_val};

// This fixture owns the actor loop. Keep driving it until the actual reply,
// with one deadline even when unrelated commands keep arriving.
async fn drive_until<T>(actor: &mut RelayActor, reply: impl Future<Output = T>, phase: &str) -> T {
    tokio::time::timeout(StdDuration::from_secs(2), async {
        tokio::pin!(reply);
        loop {
            tokio::select! {
                biased;
                result = &mut reply => return result,
                command = actor.rx.recv() => actor.handle(command.expect("actor mailbox")).await,
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("idle fixture timed out waiting for {phase}"))
}

fn queue_snapshot(actor: &RelayActor) -> oneshot::Receiver<RelaySnapshot> {
    let (response, rx) = oneshot::channel();
    let command = Command::Snapshot { response };
    assert!(actor.command_tx.try_send(command).is_ok());
    rx
}

async fn ready(with_backlog: bool) -> HttpFixture {
    let (mut seed, device_id, tenant_id, _, spki, _) =
        stream_identity_tests::shared_device_fixture();
    // Give the echo device the same HTTP service as HttpFixture::grant.
    let service_id = Uuid::from_u128(0x4_4704);
    seed.services.push(ServiceSpec {
        service_id,
        service_type: crate::HTTP_FORWARD_SERVICE_TYPE.into(),
        capabilities: serde_json::json!({"operations": [crate::HTTP_FORWARD_OPERATION]}),
        ..seed.services[0].clone()
    });
    seed.grants.push(GrantSpec {
        service_id,
        permissions: PermissionSet {
            operations: BTreeSet::from([crate::HTTP_FORWARD_OPERATION.into()]),
        },
        ..seed.grants[0].clone()
    });
    let catalog = MemoryCatalog::new();
    catalog.seed_fixture(&seed).await.unwrap();
    let device = catalog
        .resolve_device(&spki, Utc::now())
        .await
        .unwrap()
        .unwrap();

    // Keep the test actor, discard its fabricated M1 session. Exercise both
    // production registrations, including the real token lengths and M2 box.
    let dummy = SessionKey {
        tenant_id,
        device_id,
        session_id: String::new(),
        epoch: 0,
    };
    let (mut actor, _) = admitted_control_actor(device.clone(), dummy.clone());
    actor.remove_session(&dummy.scope()).unwrap();
    actor.catalog = Arc::new(catalog);
    let mut hello = stream_identity_tests::hello(device_id, "idle-state");
    // Mirror the session capabilities in the standard exit's m2_hello.
    // The relay still has its default limits, including park disabled.
    for feature in [
        wire::ORDERED_ROTATION_FEATURE,
        wire::OWNER_FENCING_FEATURE,
        tunnel_protocol::http_open::FEATURE,
        wire::PRINCIPAL_SESSIONS_END_FEATURE,
        tunnel_protocol::HTTP_WINDOW_SPLIT_FEATURE,
        tunnel_protocol::ROTATE_CANDIDATE_FAILED_FEATURE,
        tunnel_protocol::ROTATE_WARM_CANDIDATE_FEATURE,
        tunnel_protocol::HTTP_BODY_ZSTD_FEATURE,
        tunnel_protocol::IDLE_DATA_PARK_FEATURE,
    ] {
        hello.features.push(feature.to_owned());
    }
    let prior = with_backlog.then(|| queue_snapshot(&actor));
    let (tx, rx) = oneshot::channel();
    actor.begin_register_forwarded_control(device, spki.clone(), hello, tx);
    let control = drive_until(&mut actor, rx, "control registration")
        .await
        .unwrap()
        .unwrap();
    if let Some(mut prior) = prior {
        assert!(prior.try_recv().unwrap().sessions.is_empty());
    }
    let ControlMessage::Welcome(welcome) = wire::parse_control(control.welcome.as_bytes()).unwrap()
    else {
        panic!("expected WELCOME");
    };
    let device = actor
        .catalog
        .resolve_device(&spki, Utc::now())
        .await
        .unwrap()
        .unwrap();
    let prior = with_backlog.then(|| queue_snapshot(&actor));
    let (tx, rx) = oneshot::channel();
    assert!(
        actor
            .begin_attach_forwarded_data(device, spki, welcome.attachment_ticket, tx)
            .is_none()
    );
    let data = drive_until(&mut actor, rx, "data attachment")
        .await
        .unwrap()
        .unwrap();
    if let Some(mut prior) = prior {
        let snapshot = prior.try_recv().unwrap();
        assert_eq!(snapshot.sessions.len(), 1);
        assert_eq!(snapshot.sessions[0].attached_sockets, 1);
    }
    let mut fixture = HttpFixture {
        actor,
        key: control.key,
        carrier: data.carrier,
        control_rx: control.rx,
        data_rx: data.rx,
        registrations: Vec::new(),
        connectors: Vec::new(),
        allow_body_zstd: false,
    };
    assert!(matches!(
        fixture.recv_control().await,
        ControlMessage::DataReady(_)
    ));
    assert!(fixture.actor.tickets.is_empty());
    fixture
}

async fn echo(f: &mut HttpFixture) {
    let now = Utc::now();
    let consumer = AuthenticatedConsumer {
        tenant_id: f.key.tenant_id,
        principal_id: f.actor.sessions[&f.key.scope()].identity.owner_user_id,
    };
    let service_id = Uuid::from_u128(31);
    let grant = f
        .actor
        .catalog
        .authorize(&consumer, f.key.device_id, service_id, now, now)
        .await
        .unwrap()
        .unwrap();
    let challenge = AuthorizationChallenge::new(
        "echo-auth",
        f.key.session_id.clone(),
        EPOCH,
        1,
        "echo-challenge",
        "echo-nonce",
        service_id.to_string(),
        wire::permission_digest(&grant, &service_id.to_string()),
        grant.revision,
    );
    let (response, mut result) = oneshot::channel();
    f.actor
        .dispatch_echo(DispatchRequest {
            consumer,
            device_id: f.key.device_id,
            service_id,
            grant,
            body: vec![1],
            consumer_expires_at: now + Duration::minutes(1),
            response,
        })
        .await;
    assert!(matches!(f.recv_control().await, ControlMessage::Open(open) if open.stream_id == 1));
    f.actor
        .inbound_control(
            f.key.clone(),
            ControlMessage::AuthorizationChallenge(challenge),
        )
        .await;
    let reply = drive_until(&mut f.actor, f.control_rx.recv(), "echo authorization").await;
    let Some(ControlOutbound::Text(mut text)) = reply else {
        panic!("expected an echo authorization reply");
    };
    assert!(matches!(
        wire::parse_control(text.as_bytes()),
        Ok(ControlMessage::AuthorizationConfirmed(_))
    ));
    text.release();
    assert!(matches!(f.drain_data().as_slice(), [data, fin]
        if data.kind == FrameKind::Data && fin.kind == FrameKind::Fin && fin.sequence == 2));
    // A delayed ACK makes the completed-echo tombstone observable before FORGET.
    f.inbound(Frame::data(EPOCH, GENERATION, 1, 1, 1, vec![1])).await;
    f.inbound(Frame::fin(EPOCH, GENERATION, 1, 2, 1)).await;
    assert!(matches!(result.try_recv(), Ok(EchoOutcome::Success(v)) if v == [1]));
    assert_eq!(f.actor.sessions[&f.key.scope()].unary_tombstones.len(), 1);
    f.inbound(Frame::ack(EPOCH, GENERATION, 1, 2)).await;
    f.drain_data();
}

async fn http(f: &mut HttpFixture, count: usize) {
    let mut bytes = Vec::new();
    let head = ResponseHead {
        status: 200,
        headers: Vec::new(),
        body_length: Some(0),
    };
    encode_response_head(
        &head,
        &ResponsePolicy::new(1024).unwrap(),
        Method::Get,
        &mut bytes,
    )
    .unwrap();
    bytes.extend_from_slice(&END_RECORD);
    for index in 0..count {
        let registration = f.admit_http(index).await;
        let id = registration.base.stream_id;
        f.registrations.push(registration);
        f.send_request(id).await;
    }
    for id in 1..=count as u64 {
        f.response_data(id, 1, &bytes).await;
        assert!(f.read_chunk(id).await == bytes);
        let fin = Frame::fin(EPOCH, GENERATION, id, 2, 2);
        f.connectors[id as usize - 1]
            .send_frame(Direction::ConnectorToRelay, &fin)
            .unwrap();
        f.inbound(fin).await;
        assert!(matches!(f.read(id).try_recv(), Ok(HttpRead::Fin)));
        f.drain_data();
        let operation = f.registration(id).base.operation_id.clone();
        assert!(f.actor.close_echo_stream(&f.key, id, &operation));
        assert!(f.actor.flush_owner_stream_forgets(&f.key));
    }
    f.registrations.clear();
}

// Pass the cfg and --extern only to the relay's lib test target. An ordinary
// ignored-test run still exercises the fixture and prints sizes/capacities.
#[derive(Clone, Copy)]
struct Meter(fn() -> u64);

impl Meter {
    #[allow(unexpected_cfgs, reason = "private cfg from measure-idle-session.sh")]
    fn linked() -> Option<Self> {
        #[cfg(au_session_alloc)]
        {
            Some(Self(|| session_heap::snapshot()[3]))
        }
        #[cfg(not(au_session_alloc))]
        {
            None
        }
    }

    fn released<T>(self, value: T) -> u64 {
        let before = (self.0)();
        drop(black_box(value));
        before.checked_sub((self.0)()).expect("unrelated allocation")
    }

    fn controls(self) {
        assert_eq!(self.released(vec![0_u8; 4096]), 4096);
        // RotationState::new constructs two of these. An empty string
        // isolates the node itself from the bytes of the identifier.
        let node = self.released(BTreeSet::from([String::new()]));
        println!("singleton_connection_set_node_bytes={node}");
        // No messages. Separate the fixed channel cost from element storage,
        // and vary only the permit limit. Never add these to the session.
        for limit in [1, 128] {
            println!(
                "empty_channel limit={limit} unit={} control={} data={}",
                self.released(mpsc::channel::<()>(limit)),
                self.released(mpsc::channel::<ControlOutbound>(limit)),
                self.released(mpsc::channel::<DataOutbound>(limit)),
            );
        }
        // Backing tables only. A reserve is a sizing control, not a fleet run.
        let mut sessions = IssuedMap::<DeviceScope, Box<DeviceSession>>::default();
        let mut users = HashMap::<UserSessionScope, usize>::new();
        sessions.reserve(20_000);
        users.reserve(20_000);
        println!(
            "reserve=20000 session_capacity={} session_table_bytes={} \
             user_capacity={} user_table_bytes={}",
            sessions.capacity(),
            self.released(sessions),
            users.capacity(),
            self.released(users),
        );
    }
}

fn layout(s: &DeviceSession, r: &RotationRuntime) {
    println!(
        "layout session={} rotation={} control_item={} data_item={} pending_entry={} \
         tombstone_entry={} stream_entry={} live_stream={}",
        size_of::<DeviceSession>(),
        size_of::<RotationRuntime>(),
        size_of::<ControlOutbound>(),
        size_of::<DataOutbound>(),
        size_of::<(u64, PendingEcho)>(),
        size_of::<(u64, UnaryTombstone)>(),
        size_of::<(u64, Box<M2Stream>)>(),
        size_of::<M2Stream>(),
    );
    println!(
        "inside_session owner_fencing={} idle_park={} openings={} warm={} freeze={}",
        size_of_val(&s.owner_fencing),
        size_of_val(&s.idle_park),
        size_of_val(&s.http_openings),
        size_of_val(&s.warm),
        size_of_val(&s.freeze_timing),
    );
    println!(
        "inside_rotation state={} diagnostics={} attempt={} fences={} pins={} candidate={}",
        size_of_val(&r.state),
        size_of_val(&r.completed_rotation_diagnostics),
        size_of_val(&r.attempt),
        size_of_val(&r.fences),
        size_of_val(&r.peer_pins),
        size_of_val(&r.candidate),
    );
}

fn measure(mut f: HttpFixture, case: &str, calls: u64) -> Option<u64> {
    assert_eq!(f.control_rx.len() as u64, calls);
    let messages = f.drain_control();
    assert_eq!(messages.len() as u64, calls);
    for (index, message) in messages.iter().enumerate() {
        assert!(
            matches!(message, ControlMessage::StreamForget(m) if m.stream_id == index as u64 + 1)
        );
    }
    assert!(!f.actor.owner_forgets.contains_key(&f.key));
    let session = f.actor.sessions.remove(&f.key.scope()).unwrap();
    let s = &*session;
    let r = s.rotation.as_ref().unwrap();
    let carrier = s.active_carrier.as_ref().unwrap();
    assert!(s.told_ready && carrier.accepts_open_for(s) && !s.control_tx.is_closed());
    assert!(carrier.context.connection_id == r.state.active_connection_id());
    assert_eq!(s.control_tx.strong_count(), 1);
    assert_eq!(carrier.tx.strong_count(), 1);
    assert_eq!(Arc::strong_count(&s.queue_budget.usage), 1);
    assert_eq!(Arc::strong_count(&s.queue_budget.pressure), 1);
    assert_eq!(Arc::strong_count(&s.round_trip), 1);
    assert_eq!(Arc::strong_count(&carrier.disconnecting), 1);
    assert!(s.only_authority_or_rotation_due() && !s.idle_park.is_selected());
    assert!(r.completed_rotation_diagnostics.is_none() && r.tombstones.is_empty());
    assert_eq!(r.state.socket_count(), 2);
    assert_eq!(r.state.connection_history_used(), 1);
    assert_eq!(r.journal.used_bytes(), 0);
    assert_eq!(s.forgotten_stream_through, calls);
    assert_eq!(s.queued_bytes, 0);
    assert_eq!(s.queue_budget.current(), 0);
    assert!(s.ended.is_empty() && f.control_rx.is_empty() && f.data_rx.is_empty());
    assert_eq!(s.control_tx.capacity(), s.control_tx.max_capacity());
    assert_eq!(carrier.tx.capacity(), carrier.tx.max_capacity());
    let capacities = [
        s.pending.capacity(),
        s.unary_tombstones.capacity(),
        s.streams.capacity(),
        s.http_credit_waiting.capacity(),
        s.idle_park.held.capacity(),
        r.tombstones.capacity(),
    ];
    if calls == 0 {
        assert_eq!(capacities, [0; 6]);
        assert!(s.owner_id.get().is_none());
        layout(s, r);
    }
    println!(
        "case={case} sockets=2 charged=0 control_slots={} data_slots={} byte_limit={} \
         capacity_pending_tombstones_streams_credit_park_rotation={capacities:?}",
        s.control_tx.max_capacity(),
        carrier.tx.max_capacity(),
        s.queue_budget.limit(),
    );
    let m = Meter::linked()?;
    // Stand-ins for the keys held in http::{admit_control,serve_data},
    // including each cleanup guard. Report separately from the actor.
    let control_keys = m.released((f.key.clone(), f.key));
    let data_keys = m.released((Arc::new(f.carrier.clone()), f.carrier.clone(), f.carrier));
    println!("case={case} task_key_model control_bytes={control_keys} data_bytes={data_keys}");

    // Independently check the itemized count with normal drop order and
    // without assuming how much storage the session box accounts for.
    if case == "fresh_repeat" {
        let total = m.released((session, f.control_rx, f.data_rx));
        println!("case={case} retained_bytes={total}");
        return Some(total);
    }

    // Both ends of each channel and the last shared handles die in this
    // synchronous interval. Keep printing, fixture teardown and awaits out.
    let before = (m.0)();
    let parts = {
        let s = session;
        let carrier = s.active_carrier.unwrap();
        [
            ("session_box", size_of::<DeviceSession>() as u64),
            ("rotation_inclusive", m.released(s.rotation)),
            ("control_channel", m.released((s.control_tx, f.control_rx))),
            ("data_channel", m.released((carrier.tx, f.data_rx))),
            ("queue_budget", m.released(s.queue_budget)),
            ("end_tokens", m.released(s.end)),
            (
                "socket_signals",
                m.released((s.silence_check, s.round_trip, carrier.disconnecting)),
            ),
            (
                "identifiers",
                m.released((s.identity, s.owner, s.key, s.connection_id, carrier.context)),
            ),
            ("cached_owner_id", m.released(s.owner_id)),
            ("pending", m.released(s.pending)),
            ("unary_tombstones", m.released(s.unary_tombstones)),
            ("streams", m.released(s.streams)),
            ("ended", m.released(s.ended)),
            (
                "other_queues",
                m.released((
                    s.owed_acks,
                    s.terminal_fin_failed_at,
                    s.late_resets,
                    s.http_credit_waiting,
                    s.idle_park,
                    s.http_openings,
                    s.http_reclaim,
                )),
            ),
        ]
    };
    let total = before - (m.0)();
    assert_eq!(total, parts.iter().map(|(_, bytes)| bytes).sum::<u64>());
    for (name, bytes) in parts {
        println!("case={case} {name}_bytes={bytes}");
    }
    println!("case={case} retained_bytes={total}");
    Some(total)
}

#[tokio::test]
#[ignore = "run tests/measure-idle-session.sh for isolated retained-byte accounting"]
async fn retained_session() {
    // AU-IDLE-STATE-02. Exercise both queued snapshots on a separate actor
    // before measuring anything. No snapshot enters the measured cases.
    drop(ready(true).await);
    if let Some(meter) = Meter::linked() {
        meter.controls();
    }
    let cold = measure(ready(false).await, "fresh", 0);
    let mut unary = ready(false).await;
    echo(&mut unary).await;
    let _ = measure(unary, "echo", 1);
    for count in [1, 16] {
        let mut f = ready(false).await;
        http(&mut f, count).await;
        let _ = measure(f, if count == 1 { "http" } else { "http16" }, count as u64);
    }
    assert_eq!(cold, measure(ready(false).await, "fresh_repeat", 0));
}
