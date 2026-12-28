// Retained integer view, after take_result has set reusable. No payload
// allocation, waiter, cancellation or spill bank is needed for this path.
use super::{Arc, AtomicUsize, Capacity, KEEP, Layout, OnceLock, Ordering};

struct Cell;
struct Bank(std::cell::Cell<Option<Arc<Cell>>>);
impl Bank {
    fn is_full(&self) -> bool {
        let entry = self.0.take();
        let full = entry.is_some();
        self.0.set(entry);
        full
    }
    fn push(&self, entry: Arc<Cell>) -> Result<(), Arc<Cell>> {
        if self.is_full() {
            return Err(entry);
        }
        self.0.set(Some(entry));
        Ok(())
    }
}

struct Cache {
    slots: Arc<Capacity>,
    generation: AtomicUsize,
    idle: Bank,
    extra: [OnceLock<()>; 1],
}
impl Cache {
    fn limit(_: &mut Arc<Cell>, _: usize) {} // integer view has no retained bytes
    fn store_extra(&self, _: Arc<Cell>) {
        panic!("one free bank entry")
    }
    fn drain(&self) {
        self.idle.0.take();
    }
}
impl<C: AsRef<Cache>> Exchange<C> {
    fn withdraw(&self) {
        panic!("withdrawal after completed view")
    }
}
include!(concat!(env!("CARGO_MANIFEST_DIR"), "/proof-cache.rs"));

pub(super) fn retained() {
    let (shared, trimmed, after_check, value): (bool, bool, bool, i64) = kani::any();
    let slots = Capacity::lane(1, 1, 1);
    let cache = Arc::new(Cache {
        slots: slots.clone(),
        generation: AtomicUsize::new(0),
        idle: Bank(std::cell::Cell::new(None)),
        extra: [OnceLock::new()],
    });
    slots.proof_permit().transfer();
    let held = slots.proof_usage();
    assert!(held != 0);
    let cell = Arc::new(Cell);
    let pending = shared.then(|| cell.clone());
    let ticket = Exchange {
        cache: &cache,
        cell: Some(cell),
        generation: 0,
        reusable: true,
    };
    let mut response = ticket.response(Layout::Integer(value));
    assert!(response.ticket.cell.is_some() && response.ticket.reusable);
    assert!(!cache.idle.is_full() && slots.proof_usage() == held);
    assert!(matches!(response.layout, Layout::Integer(n) if n == value));
    if trimmed {
        // A trim has advanced the generation while the bank is empty.
        cache.generation.fetch_add(1, Ordering::SeqCst);
        if after_check {
            // Resume the drop path after its generation check. Recycle
            // must see the intervening trim after storing the cell.
            response.ticket.recycle();
            assert!(response.ticket.cell.is_none());
        }
    }
    drop(response);
    assert!(
        slots.proof_usage() == 0,
        "retained slot not released exactly once"
    );
    assert!(
        cache.idle.is_full() != (shared || trimmed),
        "retired or shared cell entered cache"
    );
    drop(pending);
    assert!(cache.idle.is_full() != (shared || trimmed));
    kani::cover!(!shared && !trimmed, "exclusive view recycled");
    kani::cover!(shared && !trimmed, "producer still holding the cell");
    kani::cover!(!shared && trimmed && !after_check, "old generation retired");
    kani::cover!(
        !shared && trimmed && after_check,
        "trim between check and push"
    );
}
