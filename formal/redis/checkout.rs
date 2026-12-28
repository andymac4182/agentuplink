// A completed cell is exclusively in one idle bank. The old signal can
// have another reference after the producer has released the cell.
use super::{
    Arc, AtomicUsize, Capacity, EXCLUSIVE, ManuallyDrop, OnceLock, Ordering, PENDING, Permit,
    QUEUED, SENT, SHARED_VIEW, Signal, position,
};

// Checkout clears the previous result without looking inside. Track
// occupancy with a tag and use the real buffer, cell and signal.
struct Packet {
    owner: Option<Arc<Cell>>,
    buffer: Vec<u8>,
    dispatch: Option<()>,
    output: Option<u8>,
}
struct Producer(Box<Packet>);
type Ticket<'a> = Exchange<&'a Arc<Cache>>;
struct Cache {
    generation: AtomicUsize,
    idle: std::cell::Cell<Option<Arc<Cell>>>,
}
impl Cache {
    fn take(&self) -> Option<Arc<Cell>> {
        self.idle.take()
    }
}
include!(concat!(env!("CARGO_MANIFEST_DIR"), "/proof-checkout.rs"));

pub(super) fn reissue() {
    let (view, id, generation): (bool, usize, usize) = kani::any();
    kani::assume(id < 16_384);
    let old = Arc::new(Signal::new());
    old.posted.store(
        if view { SHARED_VIEW } else { EXCLUSIVE },
        Ordering::Release,
    );
    let cell = Arc::new(Cell {
        state: AtomicUsize::new(position(id) | SENT),
        packet: OnceLock::from(Box::new(Packet {
            owner: None,
            buffer: vec![1],
            dispatch: None,
            output: view.then_some(1),
        })),
        ready: old.clone(),
    });
    let cache = ManuallyDrop::new(Arc::new(Cache {
        generation: AtomicUsize::new(generation),
        idle: std::cell::Cell::new(Some(cell)),
    }));
    let slots = Capacity::lane(1, 1, 1);
    let (ticket, sender) = cache.checkout(slots.proof_permit(), 1);
    let ticket = ManuallyDrop::new(ticket);
    let sender = ManuallyDrop::new(sender);
    let fresh = ticket.cell.as_ref().expect("checked out");
    assert!(slots.proof_usage() != 0 && Arc::ptr_eq(ticket.cache, &cache));
    assert!(!ticket.reusable && ticket.generation == generation);
    assert!(Arc::ptr_eq(&old, &fresh.ready));
    assert!(Arc::ptr_eq(fresh, sender.owner.as_ref().unwrap()));
    assert!(fresh.packet.get().is_none() && sender.output.is_none());
    assert!(sender.buffer.is_empty() && sender.dispatch.is_none());
    assert!(fresh.state.load(Ordering::Acquire) == QUEUED);
    // A delayed wake by itself cannot make a packet ready.
    old.waker.wake();
    assert!(
        fresh.ready.posted.load(Ordering::Acquire) == PENDING,
        "stale ready signal survived checkout"
    );
    assert!(sender.commit_at(None, 0));
    assert!(!sender.commit_at(None, 0));
    kani::cover!(view && id == 0, "same index after retained view");
    kani::cover!(!view && id != 0, "different index after exclusive handoff");
    kani::cover!(view && generation > 0, "new cache generation");
}
