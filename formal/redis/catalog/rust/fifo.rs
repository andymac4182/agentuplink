// Selection has exclusive access to these three tickets. Keep the actual
// atomic words inline. Only the refusal check needs a reply observer.
// Shared access and receiver loss are checked separately.
use super::*;

struct Waiting {
    work: Work,
    deadline: Option<Instant>,
    ticket: Ticket,
    reply: Open,
}
type Answer = Rc<Cell<Option<RedisResult<()>>>>;
struct Open(Option<Answer>);
impl Open {
    fn is_closed(&self) -> bool {
        false
    }
    fn send(self, result: RedisResult<()>) -> Result<(), ()> {
        if let Some(slot) = self.0 {
            slot.set(Some(result));
        }
        Ok(())
    }
}

fn entry(work: Work) -> Waiting {
    Waiting {
        work,
        deadline: None,
        ticket: Ticket::default(),
        reply: Open(None),
    }
}
fn one(id: u8) -> Waiting {
    entry(Work::One(Cmd(id, 0)))
}
fn pipeline(pipeline: Pipeline, offset: usize, count: usize) -> Waiting {
    entry(Work::Pipeline {
        pipeline,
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
    let input = match (offset, count) {
        (3, 1) => Pipeline::atomic(),
        (0, 4) => Pipeline::ordinary(),
        _ => Pipeline::with_capacity(0),
    };
    let p = pipeline(input, offset, count);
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
    let deferred = matches!(&head.work, Work::Pipeline { offset: o, count: c, .. }
                             if *o == offset && *c == count);
    let behind = q
        .try_recv()
        .is_ok_and(|w| matches!(w.work, Work::One(Cmd(2, _))));
    assert!(deferred && behind, "deferred range overtaken");
    assert!(q.try_recv().is_err());
    kani::cover!(count == 0, "empty range");
    kani::cover!(
        matches!(&head.work, Work::Pipeline {pipeline, offset: 3, count: 1}
                  if pipeline.atomic && pipeline.len() == 2),
        "deferred EXEC range"
    );
    kani::cover!(
        matches!(&head.work, Work::Pipeline {pipeline, offset: 0, count: 4}
                  if !pipeline.atomic && pipeline.len() == 4),
        "deferred ordinary range"
    );
}

// Resume at the pending pipeline with one single behind it. Split the
// deadline domains to avoid combining two different owners of group[0].
#[kani::proof]
#[kani::unwind(2)]
fn live_pipeline() {
    let due: u8 = kani::any();
    kani::assume(due > 1);
    let mut p = pipeline(Pipeline::atomic(), 3, 1);
    p.deadline = Some(Instant(due));
    let mut q = mpsc::Receiver(Some(one(2)), None);
    let mut left = None;
    let group = gather(p, &mut left, &mut q);
    let alone = matches!(group.as_slice(), [w] if
        matches!(w.work, Work::Pipeline {offset: 3, count: 1, ..}) &&
        w.ticket.0.load(Ordering::Acquire) == Ticket::SENT);
    let behind = q
        .try_recv()
        .is_ok_and(|w| matches!(w.work, Work::One(Cmd(2, _))));
    assert!(
        alone && left.is_none() && behind,
        "pipeline went with successor"
    );
    assert!(q.try_recv().is_err());
    kani::cover!(due == 2, "earliest live pipeline");
    kani::cover!(due == 255, "latest live pipeline");
}

#[kani::proof]
#[kani::unwind(2)]
fn refused_pipeline() {
    let due = u8::from(kani::any::<bool>());
    let mut p = pipeline(Pipeline::ordinary(), 0, 4);
    let reply = Rc::default();
    p.reply = Open(Some(Rc::clone(&reply)));
    p.deadline = Some(Instant(due));
    let mut q = mpsc::Receiver(Some(one(2)), None);
    let mut left = None;
    let group = gather(p, &mut left, &mut q);
    assert!(matches!(reply.take(), Some(Err(RedisError::Timeout))));
    let alone = matches!(group.as_slice(), [w] if matches!(w.work, Work::One(Cmd(2, _))));
    assert!(
        alone && left.is_none() && q.try_recv().is_err(),
        "lost pipeline boundary"
    );
    kani::cover!(due == 1, "pipeline at cutoff");
    kani::cover!(due == 0, "expired pipeline");
}
