use super::{
    IsolationBudget, IsolationError, IsolationLimits, WorkClass,
    kernel::{self, LaneEvent, LaneState},
};
use crate::admission::{AdmissionBudget, AdmissionBudgetDirectory, AdmissionLimits};
use std::time::Duration;
use tokio::time::Instant;

fn admission(active_streams: usize, queued_work: usize) -> AdmissionBudget {
    let limits = AdmissionLimits::new(2, active_streams, queued_work, 1024);
    let directory = AdmissionBudgetDirectory::new(limits, limits, 1).expect("valid limits");
    directory.budget_for("peer").expect("peer admission budget")
}

fn isolated(
    active_streams: usize,
    queued_work: usize,
    rpc_slots: usize,
    bulk_slots: usize,
) -> (AdmissionBudget, IsolationBudget) {
    let admission = admission(active_streams, queued_work);
    let isolation = IsolationBudget::new(
        admission.clone(),
        IsolationLimits::new(rpc_slots, bulk_slots),
    )
    .expect("isolation limits fit the shared budget");
    (admission, isolation)
}

#[test]
fn limits_reject_empty_or_overcommitted_class_partitions() {
    let budget = admission(4, 2);
    assert!(matches!(
        IsolationBudget::new(budget.clone(), IsolationLimits::new(0, 1)),
        Err(IsolationError::InvalidLimits { .. })
    ));
    assert!(matches!(
        IsolationBudget::new(budget, IsolationLimits::new(3, 2)),
        Err(IsolationError::InvalidLimits {
            active_stream_limit: 4,
            ..
        })
    ));
}

#[test]
fn simultaneous_immediate_probes_do_not_report_a_full_class() {
    let (budget, isolation) = isolated(5, 1, 3, 2);
    for class in [WorkClass::Rpc, WorkClass::Bulk] {
        let lane = isolation.lane(class);
        // Stop one immediate probe between taking its turn and updating held.
        let _probe = lane.turn.try_acquire().expect("first probe can enter");
        let slot = isolation
            .try_reserve(class)
            .expect("an unused slot is available to another caller");
        assert_eq!(slot.class(), class);
        assert_eq!(budget.usage().peer.queued_work.used, 0);
        assert_eq!(budget.usage().global.active_streams.used, 1);
        drop(slot);
    }
    assert_eq!(isolation.usage().rpc.saturation_count, 0);
    assert_eq!(isolation.usage().bulk.saturation_count, 0);
    assert_eq!(budget.usage().global.active_streams.used, 0);
}

#[tokio::test(start_paused = true)]
async fn a_registered_waiter_gets_the_next_slot_on_a_multislot_lane() {
    let (budget, isolation) = isolated(4, 1, 3, 1);
    let mut holders: Vec<_> = (0..3)
        .map(|_| {
            isolation
                .try_reserve(WorkClass::Rpc)
                .expect("fill the lane")
        })
        .collect();
    let waiting = isolation.clone();
    let waiter = tokio::spawn(async move {
        waiting
            .reserve_until(WorkClass::Rpc, Instant::now() + Duration::from_secs(5))
            .await
    });
    wait_for_class_queue(&isolation, WorkClass::Rpc, 1).await;
    drop(holders.pop());
    assert!(matches!(
        isolation.try_reserve(WorkClass::Rpc),
        Err(IsolationError::ClassSaturated { maximum: 3, .. })
    ));
    let slot = waiter
        .await
        .expect("waiter joins")
        .expect("oldest waiter receives the slot");
    assert_eq!(budget.usage().peer.queued_work.used, 0);
    assert_eq!(isolation.usage().rpc.active, 3);
    drop((holders, slot));
    assert_eq!(budget.usage().global.active_streams.used, 0);
}

#[test]
fn fair_handoff_keeps_valid_machine_word_class_limits() {
    let budget = admission(usize::MAX, 2);
    let isolation = IsolationBudget::new(budget.clone(), IsolationLimits::new(usize::MAX - 1, 1))
        .expect("machine-word partition still fits the shared limit");

    let rpc = isolation
        .try_reserve(WorkClass::Rpc)
        .expect("large RPC lane accepts its first slot");
    let bulk = isolation
        .try_reserve(WorkClass::Bulk)
        .expect("small bulk lane accepts its slot");
    assert_eq!(budget.usage().peer.active_streams.used, 2);
    drop(rpc);
    drop(bulk);
    assert_eq!(budget.usage().peer.active_streams.used, 0);
}

#[test]
fn stalled_bulk_and_rpc_work_leave_the_other_class_its_own_slots() {
    let (budget, isolation) = isolated(4, 4, 2, 2);

    let bulk = [
        isolation
            .try_reserve(WorkClass::Bulk)
            .expect("first bulk slot"),
        isolation
            .try_reserve(WorkClass::Bulk)
            .expect("second bulk slot"),
    ];
    let rpc = [
        isolation
            .try_reserve(WorkClass::Rpc)
            .expect("first RPC slot"),
        isolation
            .try_reserve(WorkClass::Rpc)
            .expect("second RPC slot"),
    ];
    assert!(matches!(
        isolation.try_reserve(WorkClass::Bulk),
        Err(IsolationError::ClassSaturated {
            class: WorkClass::Bulk,
            maximum: 2
        })
    ));
    drop(rpc);
    drop(bulk);

    let rpc = [
        isolation
            .try_reserve(WorkClass::Rpc)
            .expect("first RPC slot"),
        isolation
            .try_reserve(WorkClass::Rpc)
            .expect("second RPC slot"),
    ];
    let bulk = [
        isolation
            .try_reserve(WorkClass::Bulk)
            .expect("first bulk slot"),
        isolation
            .try_reserve(WorkClass::Bulk)
            .expect("second bulk slot"),
    ];
    assert_eq!(budget.usage().peer.active_streams.used, 4);
    drop(rpc);
    drop(bulk);
    assert_eq!(budget.usage().peer.active_streams.used, 0);
}

#[test]
fn unisolated_admission_keeps_using_the_same_shared_stream_limit() {
    let (budget, isolation) = isolated(2, 2, 1, 1);
    let rpc = isolation
        .try_reserve(WorkClass::Rpc)
        .expect("isolated RPC uses one shared stream slot");
    let bulk = isolation
        .try_reserve(WorkClass::Bulk)
        .expect("isolated bulk uses the other shared stream slot");
    assert!(matches!(
        budget.try_reserve(crate::admission::AdmissionResource::ActiveStreams, 1),
        Err(crate::admission::AdmissionError::BudgetExceeded {
            resource: crate::admission::AdmissionResource::ActiveStreams,
            ..
        })
    ));

    drop(rpc);
    let legacy = budget
        .try_reserve(crate::admission::AdmissionResource::ActiveStreams, 1)
        .expect("unisolated path reuses capacity under the same limit");
    assert_eq!(budget.usage().peer.active_streams.used, 2);
    drop(legacy);
    drop(bulk);
    assert_eq!(budget.usage().peer.active_streams.used, 0);
}

async fn full_class_queue_does_not_block_other_immediate_class(
    blocked: WorkClass,
    immediate: WorkClass,
) {
    let (budget, isolation) = isolated(4, 1, 1, 1);
    let holder = isolation
        .try_reserve(blocked)
        .expect("first stream fills the selected class");
    let waiter_budget = isolation.clone();
    let waiter = tokio::spawn(async move {
        waiter_budget
            .reserve_until(blocked, Instant::now() + Duration::from_secs(5))
            .await
    });

    wait_for_queued_work(&budget).await;
    let other = isolation
        .reserve_until(immediate, Instant::now() + Duration::from_secs(1))
        .await
        .expect("available other class bypasses the full queue");
    assert_eq!(other.class(), immediate);
    assert_eq!(budget.usage().peer.queued_work.used, 1);
    assert_eq!(
        isolation.usage().for_class(immediate).queue_refusal_count,
        0
    );
    drop(other);

    waiter.abort();
    let _ = waiter.await;
    assert_eq!(budget.usage().peer.queued_work.used, 0);
    assert_eq!(budget.usage().peer.active_streams.used, 1);
    assert_eq!(isolation.usage().for_class(blocked).cancellation_count, 1);
    drop(holder);
    assert_eq!(budget.usage().peer.active_streams.used, 0);
}

#[tokio::test]
async fn saturated_bulk_queue_does_not_refuse_an_immediate_rpc() {
    full_class_queue_does_not_block_other_immediate_class(WorkClass::Bulk, WorkClass::Rpc).await;
}

#[tokio::test]
async fn saturated_rpc_queue_does_not_refuse_an_immediate_bulk_stream() {
    full_class_queue_does_not_block_other_immediate_class(WorkClass::Rpc, WorkClass::Bulk).await;
}

#[tokio::test]
async fn cancellation_releases_queue_and_stream_reservations() {
    let (budget, isolation) = isolated(2, 1, 1, 1);
    let holder = isolation
        .try_reserve(WorkClass::Rpc)
        .expect("hold RPC slot");
    let waiting = isolation.clone();
    let waiter = tokio::spawn(async move {
        waiting
            .reserve_until(WorkClass::Rpc, Instant::now() + Duration::from_secs(5))
            .await
    });
    wait_for_queued_work(&budget).await;

    waiter.abort();
    let _ = waiter.await;
    assert_eq!(budget.usage().peer.queued_work.used, 0);
    assert_eq!(budget.usage().peer.active_streams.used, 1);
    assert_eq!(isolation.usage().rpc.cancellation_count, 1);

    drop(holder);
    assert_eq!(budget.usage().peer.active_streams.used, 0);
}

#[tokio::test(start_paused = true)]
async fn class_deadline_releases_queued_work() {
    let (budget, isolation) = isolated(2, 1, 1, 1);
    let holder = isolation
        .try_reserve(WorkClass::Bulk)
        .expect("hold bulk slot");
    let waiting = isolation.clone();
    let deadline = Instant::now() + Duration::from_millis(10);
    let waiter =
        tokio::spawn(async move { waiting.reserve_until(WorkClass::Bulk, deadline).await });
    wait_for_class_queue(&isolation, WorkClass::Bulk, 1).await;
    tokio::time::advance(Duration::from_millis(10)).await;
    let result = waiter.await.expect("deadline task joins");
    assert!(matches!(
        result,
        Err(IsolationError::ClassDeadline {
            class: WorkClass::Bulk
        })
    ));
    assert_eq!(budget.usage().peer.queued_work.used, 0);
    assert_eq!(isolation.usage().bulk.deadline_count, 1);
    drop(holder);
    assert_eq!(budget.usage().peer.active_streams.used, 0);
}

#[tokio::test(start_paused = true)]
async fn completed_wait_reports_queue_depth_and_delay() {
    let (_budget, isolation) = isolated(2, 1, 1, 1);
    let holder = isolation
        .try_reserve(WorkClass::Rpc)
        .expect("hold RPC slot");
    let waiting = isolation.clone();
    let waiter = tokio::spawn(async move {
        waiting
            .reserve_until(WorkClass::Rpc, Instant::now() + Duration::from_secs(2))
            .await
    });
    wait_for_class_queue(&isolation, WorkClass::Rpc, 1).await;
    tokio::time::advance(Duration::from_micros(1)).await;
    drop(holder);

    let reservation = waiter
        .await
        .expect("wait task joins")
        .expect("RPC admitted");
    let usage = isolation.usage().rpc;
    assert_eq!(usage.queued, 0);
    assert_eq!(usage.queued_high_water, 1);
    assert_eq!(usage.active, 1);
    assert!(usage.total_queue_delay >= Duration::from_micros(1));
    assert!(usage.max_queue_delay >= Duration::from_micros(1));
    drop(reservation);
}

#[tokio::test(start_paused = true)]
async fn registered_waiters_keep_fifo_handoff_after_wake() {
    let (budget, isolation) = isolated(2, 2, 1, 1);
    let holder = isolation
        .try_reserve(WorkClass::Rpc)
        .expect("hold RPC slot");

    let first_budget = isolation.clone();
    let first = tokio::spawn(async move {
        first_budget
            .reserve_until(WorkClass::Rpc, Instant::now() + Duration::from_secs(60))
            .await
    });
    wait_for_class_queue(&isolation, WorkClass::Rpc, 1).await;

    let second_budget = isolation.clone();
    let second = tokio::spawn(async move {
        second_budget
            .reserve_until(WorkClass::Rpc, Instant::now() + Duration::from_secs(60))
            .await
    });
    wait_for_class_queue(&isolation, WorkClass::Rpc, 2).await;
    assert_eq!(budget.usage().peer.queued_work.used, 2);
    assert_eq!(budget.usage().global.queued_work.used, 2);

    drop(holder);
    assert!(matches!(
        isolation.try_reserve(WorkClass::Rpc),
        Err(IsolationError::ClassSaturated {
            class: WorkClass::Rpc,
            maximum: 1
        })
    ));

    let first = first
        .await
        .expect("first waiter joins")
        .expect("first waiter receives the released slot");
    assert_eq!(first.class(), WorkClass::Rpc);
    assert_eq!(isolation.usage().rpc.queued, 1);
    assert_eq!(budget.usage().peer.queued_work.used, 1);
    assert_eq!(budget.usage().global.queued_work.used, 1);
    assert_eq!(isolation.usage().rpc.active, 1);
    assert_eq!(budget.usage().peer.active_streams.used, 1);
    assert_eq!(budget.usage().global.active_streams.used, 1);

    drop(first);
    let second = second
        .await
        .expect("second waiter joins")
        .expect("second waiter receives the next released slot");
    assert_eq!(second.class(), WorkClass::Rpc);
    assert_eq!(isolation.usage().rpc.queued, 0);
    assert_eq!(budget.usage().peer.queued_work.used, 0);
    assert_eq!(budget.usage().global.queued_work.used, 0);
    drop(second);
    assert_eq!(budget.usage().peer.active_streams.used, 0);
    assert_eq!(budget.usage().global.active_streams.used, 0);
}

#[tokio::test(start_paused = true)]
async fn canceling_first_waiter_hands_turn_to_next_waiter() {
    let (budget, isolation) = isolated(2, 2, 1, 1);
    let holder = isolation
        .try_reserve(WorkClass::Rpc)
        .expect("hold RPC slot");

    let first_budget = isolation.clone();
    let first = tokio::spawn(async move {
        first_budget
            .reserve_until(WorkClass::Rpc, Instant::now() + Duration::from_secs(60))
            .await
    });
    wait_for_class_queue(&isolation, WorkClass::Rpc, 1).await;

    let second_budget = isolation.clone();
    let second = tokio::spawn(async move {
        second_budget
            .reserve_until(WorkClass::Rpc, Instant::now() + Duration::from_secs(60))
            .await
    });
    wait_for_class_queue(&isolation, WorkClass::Rpc, 2).await;
    assert_eq!(budget.usage().peer.queued_work.used, 2);
    assert_eq!(budget.usage().global.queued_work.used, 2);

    first.abort();
    assert!(
        first
            .await
            .expect_err("first waiter was canceled")
            .is_cancelled()
    );
    assert_eq!(isolation.usage().rpc.cancellation_count, 1);
    assert_eq!(isolation.usage().rpc.queued, 1);
    assert_eq!(budget.usage().peer.queued_work.used, 1);
    assert_eq!(budget.usage().global.queued_work.used, 1);

    drop(holder);
    let second = second
        .await
        .expect("second waiter joins")
        .expect("second waiter receives the released slot");
    assert_eq!(second.class(), WorkClass::Rpc);
    assert_eq!(isolation.usage().rpc.queued, 0);
    assert_eq!(budget.usage().peer.queued_work.used, 0);
    assert_eq!(budget.usage().global.queued_work.used, 0);
    drop(second);
    assert_eq!(budget.usage().peer.active_streams.used, 0);
    assert_eq!(budget.usage().global.active_streams.used, 0);
}

#[tokio::test(start_paused = true)]
async fn first_waiter_deadline_hands_turn_to_next_waiter() {
    let (budget, isolation) = isolated(2, 2, 1, 1);
    let holder = isolation
        .try_reserve(WorkClass::Rpc)
        .expect("hold RPC slot");

    let first_budget = isolation.clone();
    let first_deadline = Instant::now() + Duration::from_millis(10);
    let first = tokio::spawn(async move {
        first_budget
            .reserve_until(WorkClass::Rpc, first_deadline)
            .await
    });
    wait_for_class_queue(&isolation, WorkClass::Rpc, 1).await;

    let second_budget = isolation.clone();
    let second = tokio::spawn(async move {
        second_budget
            .reserve_until(WorkClass::Rpc, Instant::now() + Duration::from_secs(1))
            .await
    });
    wait_for_class_queue(&isolation, WorkClass::Rpc, 2).await;
    assert_eq!(budget.usage().peer.queued_work.used, 2);
    assert_eq!(budget.usage().global.queued_work.used, 2);

    tokio::time::advance(Duration::from_millis(10)).await;
    assert!(matches!(
        first.await.expect("deadline waiter joins"),
        Err(IsolationError::ClassDeadline {
            class: WorkClass::Rpc
        })
    ));
    assert_eq!(isolation.usage().rpc.deadline_count, 1);
    assert_eq!(isolation.usage().rpc.queued, 1);
    assert_eq!(budget.usage().peer.queued_work.used, 1);
    assert_eq!(budget.usage().global.queued_work.used, 1);

    drop(holder);
    let second = second
        .await
        .expect("second waiter joins")
        .expect("second waiter receives the released slot");
    assert_eq!(second.class(), WorkClass::Rpc);
    assert_eq!(isolation.usage().rpc.queued, 0);
    assert_eq!(budget.usage().peer.queued_work.used, 0);
    assert_eq!(budget.usage().global.queued_work.used, 0);
    drop(second);
    assert_eq!(budget.usage().peer.active_streams.used, 0);
    assert_eq!(budget.usage().global.active_streams.used, 0);
}

#[tokio::test]
async fn a_full_shared_queue_still_allows_a_fresh_immediate_stream() {
    let (budget, isolation) = isolated(3, 1, 1, 1);
    let queued = budget
        .try_reserve(crate::admission::AdmissionResource::QueuedWork, 1)
        .expect("fill shared queue resource");
    let rpc = isolation
        .reserve_until(WorkClass::Rpc, Instant::now() + Duration::from_secs(1))
        .await
        .expect("immediate class admission precedes queue reservation");
    assert_eq!(budget.usage().peer.queued_work.used, 1);
    drop(rpc);
    drop(queued);
    assert_eq!(budget.usage().peer.queued_work.used, 0);
}

#[tokio::test]
async fn full_shared_queue_reports_saturation_without_leaking_stream_slots() {
    let (budget, isolation) = isolated(3, 1, 1, 1);
    let rpc = isolation
        .try_reserve(WorkClass::Rpc)
        .expect("fill RPC class");
    let bulk = isolation
        .try_reserve(WorkClass::Bulk)
        .expect("fill bulk class");
    let queued = budget
        .try_reserve(crate::admission::AdmissionResource::QueuedWork, 1)
        .expect("fill shared waiting budget");

    assert!(matches!(
        isolation
            .reserve_until(WorkClass::Rpc, Instant::now() + Duration::from_secs(1))
            .await,
        Err(IsolationError::Admission(
            crate::admission::AdmissionError::BudgetExceeded {
                resource: crate::admission::AdmissionResource::QueuedWork,
                ..
            }
        ))
    ));
    assert_eq!(isolation.usage().rpc.queue_refusal_count, 1);
    assert_eq!(budget.usage().peer.active_streams.used, 2);

    drop(queued);
    drop(rpc);
    drop(bulk);
    assert_eq!(budget.usage().peer.queued_work.used, 0);
    assert_eq!(budget.usage().peer.active_streams.used, 0);
}

async fn wait_for_queued_work(budget: &AdmissionBudget) {
    for _ in 0..100 {
        if budget.usage().peer.queued_work.used == 1 {
            return;
        }
        tokio::task::yield_now().await;
    }
    panic!("waiter did not reserve shared queued work");
}

async fn wait_for_class_queue(isolation: &IsolationBudget, class: WorkClass, expected: usize) {
    for _ in 0..100 {
        if isolation.usage().for_class(class).queued == expected {
            return;
        }
        tokio::task::yield_now().await;
    }
    panic!("class waiter did not reach the expected queue depth");
}

impl super::IsolationUsage {
    fn for_class(self, class: WorkClass) -> super::ClassUsage {
        match class {
            WorkClass::Rpc => self.rpc,
            WorkClass::Bulk => self.bulk,
        }
    }
}

#[test]
fn production_lane_kernel_preserves_its_capacity_invariants() {
    for maximum in 0..=5 {
        for held in 0..=6 {
            let state = LaneState { held, maximum };
            let acquired = kernel::transition(state, LaneEvent::Acquire);
            if held < maximum {
                assert_eq!(acquired.map(|next| next.held), Some(held + 1));
            } else {
                assert_eq!(acquired, None);
            }
            let released = kernel::transition(state, LaneEvent::Release);
            if held != 0 {
                assert_eq!(released.map(|next| next.held), Some(held - 1));
            } else {
                assert_eq!(released, None);
            }
        }
    }
    assert!(kernel::partition_fits(2, 3, 5));
    assert!(!kernel::partition_fits(2, 4, 5));
    assert!(!kernel::partition_fits(usize::MAX, 1, usize::MAX));
    assert!(!kernel::partition_fits(0, 1, 5));
}
