#[path = "../../../crates/mesh-test-support/src/resp.rs"]
mod resp;

#[kani::proof]
#[kani::unwind(40)]
fn resp_parser_rejects_one_byte_short_prefix() {
    const FIRST: &[u8] = b"*2\r\n$3\r\nSET\r\n$1\r\nk\r\n";
    let mut pipeline = [0u8; 64];
    pipeline[..FIRST.len()].copy_from_slice(FIRST);
    let result = resp::parse_command(&pipeline[..FIRST.len() - 1]);
    assert!(result.is_none());
    kani::cover!(result.is_none());
}

#[kani::proof]
#[kani::unwind(40)]
fn resp_parser_consumes_only_the_first_pipeline_command() {
    const FIRST: &[u8] = b"*2\r\n$3\r\nSET\r\n$1\r\nk\r\n";
    const SECOND: &[u8] = b"*1\r\n$4\r\nPING\r\n";
    let mut pipeline = [0u8; 64];
    pipeline[..FIRST.len()].copy_from_slice(FIRST);
    pipeline[FIRST.len()..FIRST.len() + SECOND.len()].copy_from_slice(SECOND);
    let total = FIRST.len() + SECOND.len();

    let (command, consumed) = resp::parse_command(&pipeline[..total]).unwrap();
    assert_eq!(consumed, FIRST.len());
    assert_eq!(command.name, "SET");
    assert_eq!(command.args, [b"k".to_vec()]);
    assert!(!pipeline[consumed..total].is_empty());
    kani::cover!(consumed == FIRST.len());
    kani::cover!(!pipeline[consumed..total].is_empty());
}

#[path = "../../../crates/mesh-test-support/src/cancellation.rs"]
mod cancellation;
#[path = "../../../crates/mesh-test-support/src/fault_schedule.rs"]
mod fault_schedule;

#[kani::proof]
#[kani::unwind(8)]
fn resource_leases_conserve_independent_counts_and_refuse_overflow() {
    use cancellation::{ResourceKind, ResourceLedger};

    let first: usize = kani::any();
    let second: usize = kani::any();
    let task_count: usize = kani::any();
    let ledger = ResourceLedger::default();
    let first_lease = ledger.hold(ResourceKind::BodyBytes, first).unwrap();
    let tasks = ledger.hold(ResourceKind::Tasks, task_count).unwrap();
    match first.checked_add(second) {
        Some(total) => {
            let second_lease = ledger.hold(ResourceKind::BodyBytes, second).unwrap();
            assert_eq!(ledger.snapshot().body_bytes, total);
            drop(first_lease);
            assert_eq!(ledger.snapshot().body_bytes, second);
            drop(second_lease);
            kani::cover!(first != 0 && second != 0 && task_count != 0);
        }
        None => {
            assert!(ledger.hold(ResourceKind::BodyBytes, second).is_err());
            assert_eq!(ledger.snapshot().body_bytes, first);
            drop(first_lease);
            kani::cover!(true);
        }
    }
    assert_eq!(ledger.snapshot().body_bytes, 0);
    assert_eq!(ledger.snapshot().tasks, task_count);
    drop(tasks);
    assert!(ledger.snapshot().is_baseline());
}
