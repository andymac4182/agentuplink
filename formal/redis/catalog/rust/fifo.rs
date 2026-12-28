// Selection has exclusive access to these three tickets. Keep the actual
// atomic words inline, with open receivers, so only the returned Vec needs
// allocation. Shared access and receiver loss are checked separately.
use super::*;

struct Waiting {
    work: Work,
    deadline: Option<Instant>,
    ticket: Ticket,
    reply: Open,
}
struct Open;
impl Open {
    fn is_closed(&self) -> bool {
        false
    }
    fn send(self, result: RedisResult<()>) -> Result<(), ()> {
        assert!(matches!(result, Err(RedisError::Timeout)));
        Ok(())
    }
}

fn entry(work: Work) -> Waiting {
    Waiting {
        work,
        deadline: None,
        ticket: Ticket::default(),
        reply: Open,
    }
}
fn one(id: u8) -> Waiting {
    entry(Work::One(Cmd(id, 0)))
}
fn pipeline(offset: usize, count: usize) -> Waiting {
    entry(Work::Pipeline {
        pipeline: Pipeline::with_capacity(0),
        offset,
        count,
    })
}

queue_methods!();

// The first accepted single must leave a pipeline unclaimed ahead of B.
#[kani::proof]
#[kani::unwind(2)]
fn boundary() {
    let offset: usize = kani::any();
    let count: usize = kani::any();
    let p = pipeline(offset, count);
    let mut q = mpsc::Receiver(Some(p), Some(one(2)));
    let mut left = None;
    let batch = gather(one(1), &mut left, &mut q);
    assert!(
        batch.len() == 1 && matches!(batch[0].work, Work::One(Cmd(1, _))),
        "mixed pipeline"
    );
    let head = ready(next(&mut left, &mut q)).unwrap();
    assert!(left.is_none());
    assert!(head.ticket.0.load(Ordering::Acquire) == Ticket::WAITING);
    assert!(
        matches!(head.work, Work::Pipeline { offset: o, count: c, .. } if o == offset && c == count),
        "deferred range overtaken"
    );
    assert!(matches!(q.try_recv().unwrap().work, Work::One(Cmd(2, _))));
    assert!(q.try_recv().is_err());
    kani::cover!(count == 0, "empty range");
    kani::cover!(offset > 0 && count > 1, "nontrivial range");
}

// Resume at the pending pipeline with one single behind it. Split the
// deadline domains to avoid combining two different owners of group[0].
#[kani::proof]
#[kani::unwind(2)]
fn live_pipeline() {
    let due: u8 = kani::any();
    kani::assume(due > 1);
    let mut p = pipeline(1, 2);
    p.deadline = Some(Instant(due));
    let mut q = mpsc::Receiver(Some(one(2)), None);
    let mut left = None;
    let group = gather(p, &mut left, &mut q);
    assert!(
        group.len() == 1 && left.is_none(),
        "pipeline went with successor"
    );
    assert!(matches!(
        group[0].work,
        Work::Pipeline {
            offset: 1,
            count: 2,
            ..
        }
    ));
    assert!(group[0].ticket.0.load(Ordering::Acquire) == Ticket::SENT);
    assert!(matches!(q.try_recv().unwrap().work, Work::One(Cmd(2, _))));
    assert!(q.try_recv().is_err());
    kani::cover!(due == 2, "earliest live pipeline");
    kani::cover!(due == 255, "latest live pipeline");
}

#[kani::proof]
#[kani::unwind(2)]
fn refused_pipeline() {
    let due = u8::from(kani::any::<bool>());
    let mut p = pipeline(1, 2);
    p.deadline = Some(Instant(due));
    let mut q = mpsc::Receiver(Some(one(2)), None);
    let mut left = None;
    let group = gather(p, &mut left, &mut q);
    assert!(group.len() == 1 && left.is_none(), "lost pipeline boundary");
    assert!(matches!(group[0].work, Work::One(Cmd(2, _))));
    assert!(q.try_recv().is_err());
    kani::cover!(due == 1, "pipeline at cutoff");
    kani::cover!(due == 0, "expired pipeline");
}
