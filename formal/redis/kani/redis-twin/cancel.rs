use super::*;
use crate::{Config, window::Window};

// Active indices are bounded by batches × commands even when every owner
// has gone away. A cancelled wire position is not a free physical slot.
#[kani::proof]
#[kani::unwind(2)]
fn twin_hint_bounds() {
    let config = Config {
        queue: kani::any(),
        max_batches: kani::any(),
        batch_commands: kani::any(),
        ..Config::default()
    };
    kani::assume((1..=65_536).contains(&config.queue));
    kani::assume((1..=16).contains(&config.max_batches));
    kani::assume((1..=1024).contains(&config.batch_commands));
    let callers = Window::callers(&config);
    let active = config.max_batches * config.batch_commands;
    assert!(callers >= active && callers > config.queue && callers <= 67_585);
    let hints = Cancellations::new(callers);
    let sent: bool = kani::any();
    let id: usize = kani::any();
    kani::assume(id < if sent { active } else { config.queue });
    let bit = 2 * id + usize::from(sent);
    assert!(bit / WIDTH < hints.count);
    kani::cover!(
        id == 65_535 && !sent && callers == 67_585,
        "last waiting owner"
    );
    kani::cover!(
        id == 16_383 && sent && config.queue == 1,
        "full adaptive window"
    );
}

impl Cancellations {
    pub(crate) fn proof_word(count: usize) -> Self {
        let mut hints = Self::new(count);
        assert!(hints.count == 1);
        hints.words = OnceLock::from(vec![AtomicUsize::new(0)].into_boxed_slice());
        hints
    }
}

// An under-budget scan must not discard a mark. Duplicate marks coalesce
// and the sent and waiting positions for the same id remain distinct.
#[kani::proof]
#[kani::unwind(3)]
fn twin_hint_drain() {
    let id: usize = kani::any();
    kani::assume(id < 32);
    let sent: bool = kani::any();
    let both: bool = kani::any();
    // Begin after the lazy bitmap allocation. The std Once initialization
    // slow path uses ptr_mask, which Kani cannot verify on this host.
    let hints = Cancellations::proof_word(32);
    hints.mark(id, sent);
    hints.mark(id, sent);
    if both {
        hints.mark(id, !sent);
    }
    let mut short = 63;
    assert!(hints.drain(0, &mut short, |_, _| panic!("budget exceeded")) == 0);
    assert!(short == 0);
    let mut left = 64;
    let mut seen = [false; 2];
    assert!(
        hints.drain(0, &mut left, |slot, active| {
            assert!(slot == id);
            let bit = usize::from(active);
            assert!(!seen[bit], "duplicate cancellation");
            seen[bit] = true;
        }) == 0
    );
    assert!(seen[usize::from(sent)] && seen[usize::from(!sent)] == both);
    assert!(left == 63 - usize::from(both));
    let mut again = 64;
    assert!(hints.drain(0, &mut again, |_, _| panic!("stale cancellation")) == 0);
    assert!(again == 64);
    kani::cover!(both && id == 31, "highest two bits");
    kani::cover!(!both && !sent && id == 0, "first parked slot");
}
