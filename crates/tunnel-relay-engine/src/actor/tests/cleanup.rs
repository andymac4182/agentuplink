use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use chrono::{Duration as ChronoDuration, Utc};
use tokio::sync::{mpsc, oneshot};
use tunnel_catalog::{
    Catalog, CatalogFixture, FixtureDevice, MembershipRecord, MembershipRole, MemoryCatalog,
    OwnerClaimRequest, OwnerToken, SharedCatalog, TenantRecord, UserRecord,
};
use uuid::Uuid;

use super::{
    AbortOnDropJoinHandle, CLEANUP_QUEUE_CAPACITY, CarrierKey, ChannelOccupancy, CleanupDispatcher,
    CleanupWorker, ControlOutbound, DataOutbound, Ordering, OwnerCleanupItem, QueueBudget,
    RESERVED_CONTROL_BYTES, RESERVED_CONTROL_SLOTS, RotationAttemptIdentity, SessionIdentity,
    SessionKey, TERMINAL_CLEANUP_BATCH, TerminalCleanup, TerminalCleanupDispatcher,
    control_occupancy, data_occupancy, queue_control, queue_data, send_registration,
};
use crate::wire;

fn owner_token(epoch: u64) -> OwnerToken {
    OwnerToken {
        deployment_incarnation: "cleanup-test".into(),
        tenant_id: Uuid::from_u128(1),
        device_id: Uuid::from_u128(2),
        node_id: "node".into(),
        boot_id: "boot".into(),
        session_id: format!("session-{epoch}"),
        epoch,
    }
}

fn owner_request(session_id: &str) -> OwnerClaimRequest {
    OwnerClaimRequest {
        deployment_incarnation: "cleanup-test".into(),
        tenant_id: Uuid::from_u128(1),
        device_id: Uuid::from_u128(2),
        node_id: "node".into(),
        boot_id: "boot".into(),
        session_id: session_id.into(),
        lease_expires_at: Utc::now() + ChronoDuration::seconds(30),
    }
}

fn session_key(label: &str, epoch: u64) -> SessionKey {
    SessionKey::new(SessionIdentity {
        tenant_id: Uuid::from_u128(1),
        device_id: Uuid::from_u128(2),
        session_id: label.to_owned(),
        epoch,
    })
}

#[tokio::test]
async fn dropped_terminal_cleanup_guard_enqueues_exact_identity() {
    let (tx, mut rx) = mpsc::channel(TERMINAL_CLEANUP_BATCH);
    let dispatcher = TerminalCleanupDispatcher::new(tx);
    let key = session_key("dropped", 7);
    {
        let _guard = dispatcher.guard(TerminalCleanup::Control(key.clone()), None, None);
    }
    assert_eq!(
        rx.recv().await,
        Some(TerminalCleanup::Control(key)),
        "a dropped handler must enqueue terminal cleanup without awaiting"
    );
}

#[test]
fn the_cleanup_queue_holds_every_socket_there_can_be() {
    use super::terminal_cleanup_capacity;
    let limits = crate::RelayLimits {
        max_devices: 20_000,
        max_streams_per_device: 64,
        ..crate::RelayLimits::default()
    };
    assert_eq!(
        terminal_cleanup_capacity(&limits),
        20_000 * 132 + limits.max_pending_operations
    );
    let least = crate::RelayLimits {
        max_devices: 1,
        max_streams_per_device: 1,
        max_pending_operations: 1,
        ..limits
    };
    assert_eq!(terminal_cleanup_capacity(&least), TERMINAL_CLEANUP_BATCH);
    // docs/relay-capacity.md gives the memory for 20,000 exits from this.
    assert_eq!(std::mem::size_of::<TerminalCleanup>(), 48);
    assert_eq!(std::mem::size_of::<super::Command>(), 152);
}

/// The consumer stands still while sockets come and go.  What is live and
/// what is queued never exceed the queue, nothing waits anywhere else, and
/// one too many is refused before it is admitted.
#[tokio::test]
async fn nothing_waits_outside_the_cleanup_queue() {
    let (tx, mut rx) = mpsc::channel(TERMINAL_CLEANUP_BATCH);
    let dispatcher = TerminalCleanupDispatcher::new(tx);
    let mut live = std::collections::VecDeque::new();
    let mut ended = 0;
    for round in 0..10 {
        while let Some(place) = dispatcher.place() {
            let key = session_key("churn", ended + live.len() as u64);
            live.push_back(dispatcher.guard(TerminalCleanup::Control(key), Some(place), None));
        }
        assert_eq!(live.len() + rx.len(), TERMINAL_CLEANUP_BATCH, "{round}");
        for _ in 0..9 {
            ended += u64::from(live.pop_front().is_some());
        }
        assert_eq!(rx.len() as u64, ended);
        let tasks = tokio::runtime::Handle::current().metrics();
        assert_eq!(tasks.num_alive_tasks(), 0, "nobody waits for room");
    }
    assert_eq!(ended, TERMINAL_CLEANUP_BATCH as u64);
    assert!(dispatcher.place().is_none(), "the consumer has read none");
    for epoch in 0..ended {
        let Ok(TerminalCleanup::Control(key)) = rx.try_recv() else {
            panic!("{epoch} was lost");
        };
        assert_eq!(key.epoch, epoch);
    }
    assert!(dispatcher.place().is_some());
    assert!(!dispatcher.overflowed.load(Ordering::Acquire));
}

/// A guard that is not needed any more gives its place back, and one that
/// fires when the actor has gone does nothing.
#[test]
fn a_place_comes_back_unused_and_outlives_the_actor() {
    let (tx, rx) = mpsc::channel(1);
    let dispatcher = TerminalCleanupDispatcher::new(tx);
    let guard =
        |place| dispatcher.guard(TerminalCleanup::Control(session_key("one", 1)), place, None);
    let mut done = guard(dispatcher.place());
    assert!(dispatcher.place().is_none());
    done.disarm();
    drop(done);
    let last = guard(dispatcher.place());
    drop(rx);
    drop(last);
    assert!(!dispatcher.overflowed.load(Ordering::Acquire));
}

#[test]
fn terminal_cleanup_queue_saturation_sets_fail_closed_signal() {
    // Only for one that came without a place, which nothing admits.
    let (tx, _rx) = mpsc::channel(TERMINAL_CLEANUP_BATCH);
    let dispatcher = TerminalCleanupDispatcher::new(tx);
    for index in 0..TERMINAL_CLEANUP_BATCH {
        dispatcher
            .tx
            .try_send(TerminalCleanup::Control(session_key(
                &format!("queued-{index}"),
                index as u64,
            )))
            .expect("terminal cleanup queue capacity");
    }
    let started = Instant::now();
    drop(dispatcher.guard(
        TerminalCleanup::Control(session_key("overflow", 999)),
        None,
        None,
    ));
    assert!(started.elapsed() < Duration::from_millis(100));
    assert!(
        dispatcher
            .overflowed
            .load(std::sync::atomic::Ordering::Acquire)
    );
}

#[test]
fn terminal_cleanup_keeps_stale_carrier_generation_distinct() {
    let key = session_key("generation", 1);
    let stale = CarrierKey {
        session: key.clone(),
        generation: 1,
        connection_id: "old-carrier".to_owned(),
    };
    let successor = CarrierKey {
        session: key,
        generation: 2,
        connection_id: "new-carrier".to_owned(),
    };
    assert_ne!(stale, successor);
    assert_ne!(
        TerminalCleanup::Data(stale.clone()),
        TerminalCleanup::Data(successor),
        "a stale dropped carrier cleanup must retain its generation fence"
    );

    let (tx, mut rx) = mpsc::channel(TERMINAL_CLEANUP_BATCH);
    let dispatcher = TerminalCleanupDispatcher::new(tx);
    drop(dispatcher.guard(TerminalCleanup::Data(stale.clone()), None, None));
    assert_eq!(
        rx.try_recv().expect("stale cleanup command"),
        TerminalCleanup::Data(stale)
    );
}

#[test]
fn owner_claim_guard_enqueues_exact_token_and_fails_closed_on_overflow() {
    let (tx, mut rx) = mpsc::channel(1);
    let overflowed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (backlog, _drain) = super::OwnerBacklog::new(0);
    let dispatcher = CleanupDispatcher::for_test(
        tx,
        Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        overflowed.clone(),
        backlog,
    );
    let owner = owner_token(7);
    {
        let mut guard = super::OwnerClaimCleanup::new(dispatcher.clone());
        guard.arm_token(owner.clone());
    }
    assert!(matches!(
        rx.try_recv(),
        Ok(OwnerCleanupItem::Token(actual)) if actual == owner
    ));
    assert!(!overflowed.load(std::sync::atomic::Ordering::Acquire));

    let (tx, _rx) = mpsc::channel(CLEANUP_QUEUE_CAPACITY);
    // A backlog with no room: the refusal is flagged and counted.
    let (backlog, _drain) = super::OwnerBacklog::new(0);
    let dispatcher = CleanupDispatcher::for_test(
        tx.clone(),
        Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        overflowed.clone(),
        backlog,
    );
    for index in 0..CLEANUP_QUEUE_CAPACITY {
        tx.try_send(OwnerCleanupItem::Token(owner_token(index as u64)))
            .expect("cleanup queue capacity");
    }
    let mut guard = super::OwnerClaimCleanup::new(dispatcher);
    guard.arm_token(owner_token(999));
    drop(guard);
    assert!(overflowed.load(std::sync::atomic::Ordering::Acquire));
}

#[tokio::test]
async fn dropped_claim_request_guard_releases_matching_owner() {
    let catalog = MemoryCatalog::new();
    catalog
        .seed_fixture(&CatalogFixture {
            tenants: vec![TenantRecord {
                tenant_id: Uuid::from_u128(1),
                display_name: "tenant".into(),
                active: true,
            }],
            users: vec![UserRecord {
                user_id: Uuid::from_u128(3),
                display_name: "user".into(),
            }],
            identities: vec![],
            memberships: vec![MembershipRecord {
                tenant_id: Uuid::from_u128(1),
                user_id: Uuid::from_u128(3),
                role: MembershipRole::Member,
                active: true,
            }],
            devices: vec![FixtureDevice {
                tenant_id: Uuid::from_u128(1),
                device_id: Uuid::from_u128(2),
                owner_user_id: Uuid::from_u128(3),
                display_name: "device".into(),
                active: true,
                last_seen_at: None,
            }],
            credentials: vec![],
            services: vec![],
            grants: vec![],
        })
        .await
        .expect("catalog fixture");
    let request = owner_request("guard-request");
    catalog.claim_owner(&request).await.expect("claim owner");
    let worker = CleanupWorker::spawn(Arc::new(catalog.clone()) as SharedCatalog);
    let dispatcher = worker.dispatcher();
    let mut guard = super::OwnerClaimCleanup::new(dispatcher);
    guard.arm_request(request.clone());
    drop(guard);
    worker.shutdown().await;
    assert!(
        catalog
            .current_owner(request.tenant_id, request.device_id, Utc::now())
            .await
            .expect("current owner")
            .is_none()
    );
}

#[tokio::test]
async fn cleanup_worker_reports_failed_join_as_shutdown_failure() {
    let task = tokio::spawn(async {
        std::future::pending::<()>().await;
        true
    });
    task.abort();
    let worker = CleanupWorker {
        dispatcher: None,
        task: Some(AbortOnDropJoinHandle::new(task)),
    };

    assert!(
        !worker
            .shutdown_until(tokio::time::Instant::now() + Duration::from_secs(1))
            .await
    );
}

/// Physical occupancy must come from the live channel, not from any
/// logical admission count, and the saturating latch must survive a drain
/// so a bounded observation window cannot miss the peak.
#[tokio::test]
async fn physical_queue_occupancy_latches_actual_channel_depth() {
    let budget = QueueBudget::new(1_024);
    let (data_tx, mut data_rx) = mpsc::channel(4);
    let (control_tx, mut control_rx) = mpsc::channel(4);

    assert_eq!(data_occupancy(&data_tx).in_use, 0);
    assert_eq!(data_occupancy(&data_tx).capacity, 4);
    assert_eq!(control_occupancy(&control_tx).capacity, 4);

    for _ in 0..4 {
        assert!(queue_data(&data_tx, &budget, vec![0; 8]).is_ok());
    }
    assert_eq!(
        data_occupancy(&data_tx),
        ChannelOccupancy {
            in_use: 4,
            capacity: 4
        },
        "four accepted items must make the bounded data channel physically full"
    );
    assert_eq!(
        budget
            .pressure()
            .data_depth_high_water
            .load(Ordering::Acquire),
        4
    );

    // A fifth item is refused for want of a slot, not for want of bytes:
    // the byte budget still has ample headroom.
    assert!(budget.used() < budget.limit());
    assert!(queue_data(&data_tx, &budget, vec![0; 8]).is_err());
    assert_eq!(budget.pressure().data_refusals.load(Ordering::Acquire), 1);

    // Control keeps its own reserved slots while data is physically full.
    assert_eq!(control_occupancy(&control_tx).in_use, 0);
    assert!(queue_control(&control_tx, &budget, "rotate".to_owned()).is_ok());
    assert_eq!(control_occupancy(&control_tx).in_use, 1);
    assert_eq!(
        budget
            .pressure()
            .control_depth_high_water
            .load(Ordering::Acquire),
        1
    );
    assert_eq!(
        budget.pressure().control_refusals.load(Ordering::Acquire),
        0
    );

    // Draining returns the live depth to zero while the latch is retained.
    for _ in 0..4 {
        drop(data_rx.recv().await.expect("queued data item"));
    }
    drop(control_rx.recv().await.expect("queued control item"));
    assert_eq!(data_occupancy(&data_tx).in_use, 0);
    assert_eq!(control_occupancy(&control_tx).in_use, 0);
    assert_eq!(
        budget
            .pressure()
            .data_depth_high_water
            .load(Ordering::Acquire),
        4,
        "the physical high-water latch must survive a complete drain"
    );
    assert_eq!(budget.used(), 0);
}

/// A byte-budget refusal is counted on the channel that was refused and
/// the latched byte high-water mark survives release.  Data is refused at
/// the data limit (`limit - control_reserved`), control only at the full
/// limit, so the refusal counts stay per channel.
#[tokio::test]
async fn queue_byte_exhaustion_is_counted_per_channel() {
    let budget = QueueBudget::with_control_reserve(64, 16);
    let (data_tx, data_rx) = mpsc::channel(128);
    let (control_tx, control_rx) = mpsc::channel(128);
    assert_eq!(budget.limit(), 64);
    assert_eq!(budget.control_reserved(), 16);
    assert_eq!(budget.data_limit(), 48);

    assert!(queue_data(&data_tx, &budget, vec![0; 48]).is_ok());
    assert_eq!(budget.used(), 48);
    assert_eq!(
        budget.pressure().bytes_high_water.load(Ordering::Acquire),
        48
    );
    assert_eq!(
        budget
            .pressure()
            .data_bytes_high_water
            .load(Ordering::Acquire),
        48
    );
    // The data channel still has 127 free slots, so this refusal is purely
    // a data-lane byte exhaustion; control keeps its reserved bytes.
    assert!(data_occupancy(&data_tx).in_use < data_occupancy(&data_tx).capacity);
    assert!(queue_data(&data_tx, &budget, vec![0; 1]).is_err());
    assert_eq!(budget.pressure().data_refusals.load(Ordering::Acquire), 1);
    assert!(queue_control(&control_tx, &budget, "c".repeat(16)).is_ok());
    assert_eq!(budget.used(), 64);
    // Control is refused only at the explicit total bound, and that refusal
    // is counted on the control channel alone.
    assert!(queue_control(&control_tx, &budget, "c".to_owned()).is_err());
    assert_eq!(
        budget.pressure().control_refusals.load(Ordering::Acquire),
        1
    );
    assert_eq!(budget.pressure().data_refusals.load(Ordering::Acquire), 1);
    assert_eq!(
        budget
            .pressure()
            .data_bytes_high_water
            .load(Ordering::Acquire),
        48,
        "a control reservation must not move the data-byte peak"
    );

    drop(data_rx);
    drop(control_rx);
    assert_eq!(budget.used(), 0);
    assert_eq!(
        budget.pressure().bytes_high_water.load(Ordering::Acquire),
        64,
        "the latched byte high-water mark must survive release"
    );
}

/// M7-C49 regression: with the production 4 MiB session budget, 64
/// concurrent one-frame records of 32,732 bytes charge exactly the whole
/// shared budget (each record is charged twice: the retained replay chunk
/// of `body + 4` bytes and the encoded frame of `body + 4 + 64` bytes, so
/// `65_536` bytes per record and `64 * 65_536 = 4_194_304`).  Without a
/// byte reservation every subsequent rotation, cancellation and revocation
/// control message is refused for want of bytes even though the control
/// channel has free slots.  With the reservation the data lane is refused
/// at `limit - RESERVED_CONTROL_BYTES` and each of those control messages
/// still enqueues; the accounting is explicit and uses no wall clock.
#[tokio::test]
async fn reserved_control_bytes_survive_data_byte_saturation() {
    const LIMIT: usize = 4 * 1024 * 1024;
    const BODY: usize = 32_732;
    const RECORD_PREFIX: usize = 4;
    const FRAME_HEADER: usize = 64;
    const RETAINED_CHUNK: usize = BODY + RECORD_PREFIX;
    const ENCODED_FRAME: usize = RETAINED_CHUNK + FRAME_HEADER;
    const CHARGE_PER_RECORD: usize = RETAINED_CHUNK + ENCODED_FRAME;
    const STREAMS: usize = 64;
    const SLOTS: usize = 2 * STREAMS;
    assert_eq!(CHARGE_PER_RECORD, 65_536);
    assert_eq!(STREAMS * CHARGE_PER_RECORD, LIMIT);
    assert_eq!(RESERVED_CONTROL_BYTES, 131_072);
    assert_eq!(
        RESERVED_CONTROL_BYTES,
        RESERVED_CONTROL_SLOTS * tunnel_protocol::MAX_CONTROL_MESSAGE_BYTES
    );

    let budget = QueueBudget::new(LIMIT);
    assert_eq!(budget.limit(), LIMIT);
    let (data_tx, mut data_rx) = mpsc::channel(SLOTS);
    let (control_tx, mut control_rx) = mpsc::channel(SLOTS);

    // Saturate data bytes: one in-flight record per stream, charged the
    // way the actor charges it (retained chunk, then encoded frame), until
    // the budget refuses.
    let mut admitted = 0usize;
    let mut retained_bytes = 0usize;
    for _ in 0..STREAMS {
        if !budget.reserve_data(RETAINED_CHUNK) {
            break;
        }
        retained_bytes += RETAINED_CHUNK;
        if queue_data(&data_tx, &budget, vec![0; ENCODED_FRAME]).is_err() {
            budget.release(RETAINED_CHUNK);
            retained_bytes -= RETAINED_CHUNK;
            break;
        }
        admitted += 1;
    }
    assert!(data_occupancy(&data_tx).in_use < SLOTS);
    assert_eq!(control_occupancy(&control_tx).in_use, 0);
    assert_eq!(budget.pressure().data_refusals.load(Ordering::Acquire), 0);

    // Every reserved control class must still enqueue while data bytes
    // are saturated: a rotation (recovery begin plus closed, queued back
    // to back by the actor), a cancellation and a revocation close.
    // Without the byte reservation this is where the shared budget
    // refuses all of them for want of bytes despite 128 free control
    // slots.
    let attempt = RotationAttemptIdentity::new(
        "session",
        1,
        "owner",
        "rotation-c49",
        1,
        2,
        "old-c49",
        "new-c49",
    );
    let roster = tunnel_protocol::rotation_control::StreamRoster::new(
        "snapshot-c49",
        (1..=STREAMS as u64).collect(),
    );
    let start = wire::recovery_begin("reply", attempt, "episode-c49", 1, roster, 5_000);
    let wire::EncodedRecoveryStart {
        begin,
        closed,
        local_closed,
        ..
    } = wire::encode_recovery_start(
        start,
        vec!["old-c49".to_owned()],
        tunnel_protocol::MAX_ROTATION_ROSTER_ENTRIES,
    )
    .expect("recovery pair encodes");
    assert_eq!(
        wire::parse_control(closed.as_bytes()).unwrap(),
        tunnel_protocol::ControlMessage::RecoveryClosed(local_closed)
    );
    let cancel = wire::encode_control_message(&wire::cancel("session", 1, 7, "operation-7"))
        .expect("cancel encodes");
    let revoked = wire::encode_control_message(&wire::rejected(
        &wire::random_token(),
        "session",
        1,
        1,
        "session",
        "AUTHORIZATION_REVOKED",
        "device session closed",
    ))
    .expect("revocation close encodes");
    let control_bytes: usize = [&begin, &closed, &cancel, &revoked]
        .iter()
        .map(|text| text.len())
        .sum();
    assert!(control_bytes <= RESERVED_CONTROL_BYTES);
    let mut refused = Vec::new();
    for (name, text) in [
        ("rotation recovery begin", begin),
        ("rotation recovery closed", closed),
        ("cancellation", cancel),
        ("revocation close", revoked),
    ] {
        assert!(
            text.len() <= tunnel_protocol::MAX_CONTROL_MESSAGE_BYTES,
            "control messages must stay within the 32 KiB control bound"
        );
        if queue_control(&control_tx, &budget, text).is_err() {
            refused.push(name);
        }
    }
    assert!(
        refused.is_empty(),
        "control must enqueue while data bytes are saturated; refused={refused:?} admitted={admitted} used={} limit={LIMIT} control_slots_free={} control_refusals={}",
        budget.used(),
        SLOTS - control_occupancy(&control_tx).in_use,
        budget.pressure().control_refusals.load(Ordering::Acquire)
    );
    assert_eq!(control_occupancy(&control_tx).in_use, 4);
    assert_eq!(
        budget.pressure().control_refusals.load(Ordering::Acquire),
        0
    );

    // The explicit accounting behind that result: exactly the records that
    // fit the data limit were admitted, (4_194_304 - 131_072) / 65_536 =
    // 62, so the reservation of four 32 KiB control slots was never
    // charged by data and the total bound holds.
    assert_eq!(budget.control_reserved(), RESERVED_CONTROL_BYTES);
    assert_eq!(budget.data_limit(), LIMIT - RESERVED_CONTROL_BYTES);
    assert_eq!(budget.data_limit() / CHARGE_PER_RECORD, 62);
    assert_eq!(
        admitted, 62,
        "data admission must stop at the reservation boundary"
    );
    assert_eq!(budget.used(), admitted * CHARGE_PER_RECORD + control_bytes);
    assert_eq!(budget.used(), budget.data_limit() + control_bytes);
    assert!(budget.used() <= LIMIT, "the total bound stays explicit");
    assert_eq!(
        budget
            .pressure()
            .data_bytes_high_water
            .load(Ordering::Acquire),
        budget.data_limit()
    );
    // Control admission never moves the data-byte peak, so the least
    // control capacity that remained at that peak is the full reservation.
    assert_eq!(
        LIMIT
            - budget
                .pressure()
                .data_bytes_high_water
                .load(Ordering::Acquire),
        RESERVED_CONTROL_BYTES
    );

    // Data at the reservation boundary is refused, typed on the data lane,
    // and the refusal rolls back only its own charge; the 63rd record is
    // refused even though 66 data slots remain free.
    assert!(!budget.reserve_data(1));
    assert!(queue_data(&data_tx, &budget, vec![0; 1]).is_err());
    assert_eq!(budget.pressure().data_refusals.load(Ordering::Acquire), 1);
    assert_eq!(
        budget.pressure().control_refusals.load(Ordering::Acquire),
        0
    );
    assert_eq!(budget.used(), budget.data_limit() + control_bytes);

    // Draining returns every charge from both lanes to the one counter.
    for _ in 0..admitted {
        drop(data_rx.recv().await.expect("queued data frame"));
    }
    budget.release(retained_bytes);
    for _ in 0..4 {
        drop(control_rx.recv().await.expect("queued control message"));
    }
    assert_eq!(budget.used(), 0);
}

#[tokio::test]
async fn dropped_outbound_receivers_release_shared_queue_budget() {
    let budget = QueueBudget::new(128);
    let (control_tx, control_rx) = mpsc::channel(1);
    assert!(queue_control(&control_tx, &budget, "control".to_owned()).is_ok());
    assert_eq!(budget.used(), "control".len());
    drop(control_rx);
    assert_eq!(budget.used(), 0);

    let (data_tx, data_rx) = mpsc::channel(1);
    let bytes = vec![0_u8; 17];
    assert!(queue_data(&data_tx, &budget, bytes).is_ok());
    assert_eq!(budget.used(), 17);
    drop(data_rx);
    assert_eq!(budget.used(), 0);
}

#[tokio::test]
async fn failed_outbound_enqueue_rolls_back_only_its_new_charge() {
    let budget = QueueBudget::new(128);
    let (control_tx, mut control_rx) = mpsc::channel(1);
    assert!(queue_control(&control_tx, &budget, "held".to_owned()).is_ok());
    assert_eq!(budget.used(), 4);
    assert!(queue_control(&control_tx, &budget, "rejected".to_owned()).is_err());
    assert_eq!(
        budget.used(),
        4,
        "a full queue must retain the charge for its accepted item"
    );
    drop(control_rx.recv().await.expect("held control item"));
    assert_eq!(budget.used(), 0);

    let (data_tx, mut data_rx) = mpsc::channel(1);
    assert!(queue_data(&data_tx, &budget, vec![0; 6]).is_ok());
    assert!(queue_data(&data_tx, &budget, vec![0; 7]).is_err());
    assert_eq!(
        budget.used(),
        6,
        "a full data queue must retain the charge for its accepted item"
    );
    drop(data_rx.recv().await.expect("held data item"));
    assert_eq!(budget.used(), 0);

    let (closed_data_tx, closed_data_rx) = mpsc::channel(1);
    drop(closed_data_rx);
    assert!(queue_data(&closed_data_tx, &budget, vec![0; 7]).is_err());
    assert_eq!(
        budget.used(),
        0,
        "a closed queue must roll back the charge for its rejected item"
    );

    assert!(budget.reserve_data(3));
    let (closed_control_tx, closed_control_rx) = mpsc::channel(1);
    drop(closed_control_rx);
    assert!(queue_control(&closed_control_tx, &budget, "closed".to_owned()).is_err());
    assert_eq!(
        budget.used(),
        3,
        "a closed queue must preserve unrelated in-flight charges"
    );
    budget.release(3);
    assert_eq!(budget.used(), 0);
}

#[tokio::test]
async fn into_parts_keeps_in_flight_charge_until_writer_guard_drops() {
    let budget = QueueBudget::new(128);
    let (control_tx, mut control_rx) = mpsc::channel(1);
    assert!(queue_control(&control_tx, &budget, "control".to_owned()).is_ok());
    let ControlOutbound::Text(text) = control_rx.recv().await.expect("control item") else {
        panic!("expected queued control text");
    };
    let (payload, charge) = text.into_parts();
    assert_eq!(payload, "control");
    assert_eq!(budget.used(), payload.len());
    let writer_guard = (payload, charge);
    assert_eq!(budget.used(), "control".len());
    drop(writer_guard);
    assert_eq!(budget.used(), 0);

    let (data_tx, mut data_rx) = mpsc::channel(1);
    assert!(queue_data(&data_tx, &budget, vec![0; 9]).is_ok());
    let DataOutbound::Binary(bytes) = data_rx.recv().await.expect("data item") else {
        panic!("expected queued data bytes");
    };
    let (payload, charge) = bytes.into_parts();
    assert_eq!(payload.len(), 9);
    assert_eq!(budget.used(), payload.len());
    let writer_guard = (payload, charge);
    drop(writer_guard);
    assert_eq!(budget.used(), 0);
}

#[tokio::test]
async fn explicit_queue_release_is_idempotent_when_item_drops() {
    let budget = QueueBudget::new(128);
    let (control_tx, mut control_rx) = mpsc::channel(1);
    assert!(queue_control(&control_tx, &budget, "control".to_owned()).is_ok());
    let ControlOutbound::Text(mut text) = control_rx.recv().await.expect("control item") else {
        panic!("expected queued control text");
    };
    text.release();
    assert_eq!(budget.used(), 0);
    drop(text);
    assert_eq!(budget.used(), 0);

    let (data_tx, mut data_rx) = mpsc::channel(1);
    assert!(queue_data(&data_tx, &budget, vec![0; 9]).is_ok());
    let DataOutbound::Binary(mut bytes) = data_rx.recv().await.expect("data item") else {
        panic!("expected queued data bytes");
    };
    bytes.release();
    assert_eq!(budget.used(), 0);
    drop(bytes);
    assert_eq!(budget.used(), 0);
}

#[test]
fn dropped_registration_reply_returns_admitted_value_for_reclaim() {
    let (response, receiver) = oneshot::channel();
    drop(receiver);
    assert_eq!(send_registration(response, Ok(17_u64)), Some(17));
}

#[tokio::test]
async fn saturated_cleanup_queue_does_not_stall_the_actor() {
    let (tx, _rx) = mpsc::channel(CLEANUP_QUEUE_CAPACITY);
    let pending = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (backlog, _drain) = super::OwnerBacklog::new(0);
    let dispatcher = CleanupDispatcher::for_test(
        tx.clone(),
        pending.clone(),
        Arc::new(std::sync::atomic::AtomicBool::new(false)),
        backlog,
    );
    let worker = CleanupWorker {
        dispatcher: Some(dispatcher),
        task: None,
    };
    let queued_owner = owner_token(1);

    for _ in 0..CLEANUP_QUEUE_CAPACITY {
        pending.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        worker
            .dispatcher
            .as_ref()
            .expect("dispatcher")
            .tx
            .try_send(OwnerCleanupItem::Token(queued_owner.clone()))
            .expect("test queue capacity");
    }

    let started = Instant::now();
    worker.enqueue(owner_token(2));
    assert!(started.elapsed() < Duration::from_millis(100));
    assert_eq!(
        pending.load(std::sync::atomic::Ordering::Acquire),
        CLEANUP_QUEUE_CAPACITY
    );

    worker.shutdown().await;
}

/// One tenant, user and device in a fresh catalog, with no owner yet.
async fn seeded_cleanup_catalog() -> MemoryCatalog {
    let catalog = MemoryCatalog::new();
    catalog
        .seed_fixture(&CatalogFixture {
            tenants: vec![TenantRecord {
                tenant_id: Uuid::from_u128(1),
                display_name: "tenant".into(),
                active: true,
            }],
            users: vec![UserRecord {
                user_id: Uuid::from_u128(3),
                display_name: "user".into(),
            }],
            identities: vec![],
            memberships: vec![MembershipRecord {
                tenant_id: Uuid::from_u128(1),
                user_id: Uuid::from_u128(3),
                role: MembershipRole::Member,
                active: true,
            }],
            devices: vec![FixtureDevice {
                tenant_id: Uuid::from_u128(1),
                device_id: Uuid::from_u128(2),
                owner_user_id: Uuid::from_u128(3),
                display_name: "device".into(),
                active: true,
                last_seen_at: None,
            }],
            credentials: vec![],
            services: vec![],
            grants: vec![],
        })
        .await
        .expect("catalog fixture");
    catalog
}

#[tokio::test]
async fn repeated_stale_cleanup_cannot_release_a_successor() {
    let catalog = seeded_cleanup_catalog().await;
    let first = catalog
        .claim_owner(&owner_request("first"))
        .await
        .expect("first owner");
    assert!(
        catalog
            .release_owner(&first.token)
            .await
            .expect("release first")
    );
    let successor = catalog
        .claim_owner(&owner_request("successor"))
        .await
        .expect("successor owner");

    let shared: SharedCatalog = Arc::new(catalog.clone());
    let worker = CleanupWorker::spawn(shared);
    worker.enqueue(first.token.clone());
    worker.enqueue(first.token);
    worker.shutdown().await;

    let current = catalog
        .current_owner(Uuid::from_u128(1), Uuid::from_u128(2), Utc::now())
        .await
        .expect("current owner")
        .expect("successor remains");
    assert_eq!(current.token, successor.token);
}

/// A first owner released and a successor claimed on the same device:
/// the first owner's token is now superseded.
async fn superseded_catalog() -> (MemoryCatalog, OwnerToken, OwnerToken) {
    let catalog = seeded_cleanup_catalog().await;
    let first = catalog
        .claim_owner(&owner_request("first"))
        .await
        .expect("first owner");
    assert!(
        catalog
            .release_owner(&first.token)
            .await
            .expect("release first")
    );
    let successor = catalog
        .claim_owner(&owner_request("successor"))
        .await
        .expect("successor owner");
    (catalog, first.token, successor.token)
}

async fn current_owner(catalog: &MemoryCatalog) -> Option<OwnerToken> {
    catalog
        .current_owner(Uuid::from_u128(1), Uuid::from_u128(2), Utc::now())
        .await
        .expect("current owner")
        .map(|claim| claim.token)
}

/// **Task row M6-C187 (e).** A token kept in the owner backlog whose
/// session has since been superseded is released fenced: the successor
/// that now owns the device is left untouched, and the stale token is
/// still counted as handled rather than retried.
#[tokio::test]
async fn backlog_release_leaves_a_superseded_owner_untouched() {
    let (catalog, first, successor) = superseded_catalog().await;
    let (backlog, mut drain) = super::OwnerBacklog::new(usize::MAX);
    backlog.push(OwnerCleanupItem::Token(first.clone()));
    backlog.push(OwnerCleanupItem::Token(first));
    let shared: SharedCatalog = Arc::new(catalog.clone());
    let counts = super::release_backlog_until(
        &shared,
        &mut drain,
        tokio::time::Instant::now() + super::CLEANUP_SHUTDOWN_TIMEOUT,
        false,
    )
    .await;
    assert_eq!((counts.settled, counts.failed, counts.abandoned), (2, 0, 0));
    assert!(backlog.is_empty());
    assert_eq!(
        current_owner(&catalog).await,
        Some(successor),
        "releasing a superseded backlog token released the successor"
    );
}

/// **Task row M6-C187 (a).** Session owners kept in the backlog when the
/// actor ends are released by its supervisor, not dropped.
#[tokio::test]
async fn stranded_release_covers_owners_kept_in_the_backlog() {
    let catalog = seeded_cleanup_catalog().await;
    let owner = catalog
        .claim_owner(&owner_request("kept"))
        .await
        .expect("kept owner")
        .token;
    let (backlog, drain) = super::OwnerBacklog::new(usize::MAX);
    backlog.push(OwnerCleanupItem::Token(owner));
    let mut stranded = super::StrandedClaimRelease::holding(
        super::ActorCleanupState {
            claims: super::ClaimHandoffs::default(),
            backlog: drain,
        },
        &backlog,
        Arc::new(catalog.clone()),
    );
    assert_eq!(stranded.release().await, (1, 0));
    assert!(backlog.is_empty());
    assert_eq!(
        current_owner(&catalog).await,
        None,
        "an owner kept in the backlog when the actor ended was left fenced"
    );
}

/// **Task row M6-C187 (a, e), counters since M6-C189 (3).** A supervisor
/// aborted before its release ran counts how many kept owners it found
/// (the numbers its error log reports), releases them on the runtime and
/// seals the backlog.  Asserted through counters, not captured log text,
/// which depends on tracing's process-wide callsite interest cache.
#[tokio::test]
async fn aborted_stranded_release_logs_and_releases_kept_owners() {
    let catalog = seeded_cleanup_catalog().await;
    let owner = catalog
        .claim_owner(&owner_request("kept"))
        .await
        .expect("kept owner")
        .token;
    let (backlog, drain) = super::OwnerBacklog::new(usize::MAX);
    backlog.push(OwnerCleanupItem::Token(owner));
    drop(super::StrandedClaimRelease::holding(
        super::ActorCleanupState {
            claims: super::ClaimHandoffs::default(),
            backlog: drain,
        },
        &backlog,
        Arc::new(catalog.clone()),
    ));
    let counters = backlog.counters();
    assert_eq!(
        (
            counters.aborted_found.load(Ordering::Acquire),
            counters.aborted_owners.load(Ordering::Acquire),
        ),
        (1, 1),
        "the kept owner an aborted supervisor found was not counted"
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    while current_owner(&catalog).await.is_some() && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(backlog.is_empty());
    assert!(
        backlog.is_sealed(),
        "an aborted supervisor left the backlog open"
    );
    assert_eq!(current_owner(&catalog).await, None);
}

/// **Task row M6-C278 item 12.** A registry dropped with a guard still
/// parked hands the guard's armed item to its cleanup dispatcher, as
/// dropping the guard itself does; an unarmed guard queues nothing.  With
/// a live cleanup worker the owner is released (and retried by the
/// worker's `OwnerReleaseRetry` if the catalog is away).
#[tokio::test]
async fn a_registry_dropped_undrained_hands_its_armed_claims_to_the_cleanup_worker() {
    let catalog = seeded_cleanup_catalog().await;
    let owner = catalog
        .claim_owner(&owner_request("parked"))
        .await
        .expect("parked owner")
        .token;
    let worker = CleanupWorker::spawn(Arc::new(catalog.clone()));
    let dispatcher = worker.dispatcher();
    let mut claims = super::ClaimHandoffs::default();
    let mut armed = claims.deposit(Some(super::OwnerClaimCleanup::new(dispatcher.clone())));
    armed.arm_token(owner);
    let _unarmed = claims.deposit(Some(super::OwnerClaimCleanup::new(dispatcher.clone())));
    assert_eq!(claims.parked(), 2);
    drop(claims);
    assert_eq!(
        dispatcher.pending.load(Ordering::Acquire),
        1,
        "exactly the armed claim of a registry dropped undrained is queued for release"
    );
    drop(dispatcher);
    worker.shutdown().await;
    assert_eq!(
        current_owner(&catalog).await,
        None,
        "a claim parked in a registry dropped undrained was left to lease expiry"
    );
}

/// **Task row M6-C278 item 12.** With the cleanup worker already gone
/// and the backlog's draining half dropped with the same state, nothing
/// can release the claim: it is refused and counted, never kept in a
/// backlog nobody drains.
#[tokio::test]
async fn cleanup_state_dropped_with_no_worker_counts_its_parked_claim_as_refused() {
    let catalog = seeded_cleanup_catalog().await;
    let owner = catalog
        .claim_owner(&owner_request("parked"))
        .await
        .expect("parked owner")
        .token;
    let (backlog, drain) = super::OwnerBacklog::new(usize::MAX);
    let (tx, rx) = mpsc::channel(CLEANUP_QUEUE_CAPACITY);
    drop(rx);
    let dispatcher = CleanupDispatcher::for_test(
        tx,
        Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        Arc::new(std::sync::atomic::AtomicBool::new(false)),
        backlog.clone(),
    );
    let mut state = super::ActorCleanupState {
        backlog: drain,
        claims: super::ClaimHandoffs::default(),
    };
    let mut armed = state
        .claims
        .deposit(Some(super::OwnerClaimCleanup::new(dispatcher.clone())));
    armed.arm_token(owner.clone());
    drop(state);
    assert_eq!(
        (
            dispatcher.refused_count.load(Ordering::Acquire),
            dispatcher.pending.load(Ordering::Acquire),
        ),
        (1, 0),
        "a claim nothing can release must be counted as refused"
    );
    assert_eq!(current_owner(&catalog).await, Some(owner));
}

/// **Red first (task row M6-C189 (1)).** Once the supervisor's drain has
/// run, nothing will release an item kept in the backlog.  A claim guard
/// dropped before that drain is kept and released by it; one dropped
/// after it is refused and counted, leaving its owner to lease expiry,
/// instead of being kept where nothing releases it.
#[tokio::test]
async fn a_guard_dropped_after_the_supervisors_drain_is_refused_and_counted() {
    let catalog = seeded_cleanup_catalog().await;
    let (backlog, drain) = super::OwnerBacklog::new(usize::MAX);
    // The cleanup worker ended with the actor: its queue is closed.
    let (tx, rx) = mpsc::channel(CLEANUP_QUEUE_CAPACITY);
    drop(rx);
    let dispatcher = CleanupDispatcher::for_test(
        tx,
        Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        Arc::new(std::sync::atomic::AtomicBool::new(false)),
        backlog.clone(),
    );
    let mut stranded = super::StrandedClaimRelease::holding(
        super::ActorCleanupState {
            claims: super::ClaimHandoffs::default(),
            backlog: drain,
        },
        &backlog,
        Arc::new(catalog.clone()),
    );

    // Control: a guard dropped before the drain is kept, then released.
    let early = catalog
        .claim_owner(&owner_request("early"))
        .await
        .expect("early owner")
        .token;
    let mut guard = super::OwnerClaimCleanup::new(dispatcher.clone());
    guard.arm_token(early);
    drop(guard);
    assert_eq!(
        backlog.len(),
        1,
        "a guard dropped before the drain was not kept"
    );
    assert_eq!(stranded.release().await, (1, 0));
    assert_eq!(current_owner(&catalog).await, None);
    assert_eq!(dispatcher.refused_count.load(Ordering::Acquire), 0);

    // After the drain: refused and counted, never kept.
    let late = catalog
        .claim_owner(&owner_request("late"))
        .await
        .expect("late owner")
        .token;
    let mut guard = super::OwnerClaimCleanup::new(dispatcher.clone());
    guard.arm_token(late.clone());
    drop(guard);
    assert_eq!(
        backlog.len(),
        0,
        "a guard dropped after the supervisor's drain was kept where nothing releases it"
    );
    assert_eq!(
        dispatcher.refused_count.load(Ordering::Acquire),
        1,
        "a guard dropped after the supervisor's drain was not counted as refused"
    );
    assert_eq!(
        current_owner(&catalog).await,
        Some(late),
        "a refused owner must be left to lease expiry"
    );
    let counters = backlog.counters();
    assert_eq!(
        (
            counters.stranded_released.load(Ordering::Acquire),
            counters.stranded_abandoned.load(Ordering::Acquire),
        ),
        (1, 0)
    );
}

#[test]
fn a_borrowed_replay_charge_cannot_join_an_ordinary_writer_batch() {
    let budget = QueueBudget::new(4 * RESERVED_CONTROL_BYTES);
    let (tx, mut rx) = mpsc::channel(4);
    assert!(budget.reserve_data(budget.data_limit()));
    super::queue_replay(&tx, &budget, vec![1; 60]).expect("borrow from reserve");
    assert_eq!(budget.borrowed_replay(), 60);
    budget.release(budget.data_limit());
    queue_data(&tx, &budget, vec![2; 70]).expect("ordinary writer");
    let DataOutbound::Binary(replay) = rx.try_recv().unwrap() else {
        panic!("missing replay");
    };
    let DataOutbound::Binary(ordinary) = rx.try_recv().unwrap() else {
        panic!("missing ordinary frame");
    };
    let (_, mut batch) = replay.into_parts();
    let next = batch
        .take_for_batch(ordinary)
        .expect_err("different counters");
    assert_eq!(budget.current(), 130);
    assert_eq!(budget.usage.writer_bytes.load(Ordering::Acquire), 130);
    drop(batch);
    assert_eq!(budget.borrowed_replay(), 0);
    assert_eq!(budget.current(), 70);
    assert_eq!(budget.usage.writer_bytes.load(Ordering::Acquire), 70);
    drop(next);
    assert_eq!(budget.current(), 0);
    assert_eq!(budget.usage.writer_bytes.load(Ordering::Acquire), 0);
}
