use std::time::Duration;

// The production builder only constructs this variant; error propagation is checked below.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConfigError {
    ProgressBudget,
}

#[path = "../../../crates/tunnel-http-bridge/src/progress/budgets.rs"]
mod budgets;

use budgets::{ProgressBudgets, ProgressKind};

#[kani::proof]
fn each_transport_budget_checks_bounds_and_only_updates_its_field() {
    let seconds: u64 = kani::any();
    let nanos: u32 = kani::any();
    kani::assume(nanos < 1_000_000_000);
    let duration = Duration::new(seconds, nanos);

    let selector: u8 = kani::any();
    kani::assume(selector < 4);
    let kinds = [
        ProgressKind::FirstHead,
        ProgressKind::Record,
        ProgressKind::CreditStall,
        ProgressKind::FinAfterEnd,
    ];
    let original = ProgressBudgets::default();
    let updated = match selector {
        0 => original.with_first_head(duration),
        1 => original.with_record(duration),
        2 => original.with_credit_stall(duration),
        _ => original.with_fin_after_end(duration),
    };
    let valid = (seconds != 0 || nanos != 0) && (seconds < 600 || seconds == 600 && nanos == 0);
    assert_eq!(updated.is_ok(), valid);

    if let Ok(budgets) = updated {
        assert_eq!(
            budgets.get(kinds[0]),
            if selector == 0 {
                duration
            } else {
                original.get(kinds[0])
            }
        );
        assert_eq!(
            budgets.get(kinds[1]),
            if selector == 1 {
                duration
            } else {
                original.get(kinds[1])
            }
        );
        assert_eq!(
            budgets.get(kinds[2]),
            if selector == 2 {
                duration
            } else {
                original.get(kinds[2])
            }
        );
        assert_eq!(
            budgets.get(kinds[3]),
            if selector == 3 {
                duration
            } else {
                original.get(kinds[3])
            }
        );
    } else {
        assert_eq!(updated, Err(ConfigError::ProgressBudget));
    }
    kani::cover!(valid && selector == 0 && seconds == 0 && nanos == 1);
    kani::cover!(valid && selector == 1 && seconds == 600 && nanos == 0);
    kani::cover!(!valid && selector == 2 && seconds == 600 && nanos == 1);
    kani::cover!(!valid && selector == 3 && seconds == 0 && nanos == 0);
}
