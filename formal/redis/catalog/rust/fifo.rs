// The boundary and pipeline checks have exclusive ticket access. The
// follower check observes a shared atomic ticket and timeout reply.
use super::*;

// The boundary and pipeline fixtures use single-writer cells. The main
// `ticket` and `admission` proofs separately exercise the production CAS.
#[derive(Default)]
struct Ticket(Cell<u8>);
impl Ticket {
    const WAITING: u8 = 0;
    const SENT: u8 = 1;
    const GIVEN_UP: u8 = 2;

    fn settle(&self, outcome: u8) -> bool {
        if self.0.get() != Self::WAITING {
            return false;
        }
        self.0.set(outcome);
        true
    }
}
static SHARED_TICKET: AtomicU8 = AtomicU8::new(0);
enum SharedState {
    Inline(Ticket),
    Observed,
}
impl SharedState {
    const SENT: u8 = Ticket::SENT;

    fn settle(&self, outcome: u8) -> bool {
        match self {
            Self::Inline(ticket) => ticket.settle(outcome),
            Self::Observed => SHARED_TICKET
                .compare_exchange(
                    Ticket::WAITING,
                    outcome,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok(),
        }
    }

    fn load(&self) -> u8 {
        match self {
            Self::Inline(ticket) => ticket.0.get(),
            Self::Observed => SHARED_TICKET.load(Ordering::Acquire),
        }
    }

    fn has_sent(&self) -> bool {
        !self.settle(Ticket::GIVEN_UP) && self.load() == Ticket::SENT
    }
}

struct Waiting {
    work: Work,
    deadline: Option<Instant>,
    ticket: SharedState,
    reply: Open,
}
static ANSWER: AtomicU8 = AtomicU8::new(0);
struct Open(bool);
impl Open {
    fn is_closed(&self) -> bool {
        false
    }
    fn send(self, result: RedisResult<()>) -> Result<(), ()> {
        if self.0 {
            let answer = match result {
                Err(RedisError::Timeout) => 1,
                _ => 2,
            };
            ANSWER.store(answer, Ordering::Relaxed);
        }
        Ok(())
    }
}

fn entry(work: Work) -> Waiting {
    Waiting {
        work,
        deadline: None,
        ticket: SharedState::Inline(Ticket::default()),
        reply: Open(false),
    }
}
fn one(id: u8) -> Waiting {
    entry(Work::One(Cmd(id, 0)))
}
fn fifo_tag(w: &Waiting) -> u8 {
    match &w.work {
        Work::One(command) => command.0,
        Work::Pipeline { .. } => 0,
    }
}
fn pipeline(pipeline: Pipeline, offset: usize, count: usize) -> Waiting {
    entry(Work::Pipeline {
        pipeline,
        offset,
        count,
    })
}

queue_methods!(SharedState, FixedBatch<Waiting>);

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
        batch.len() == 1
            && batch.within_capacity()
            && matches!(batch.first(), Some(w) if matches!(w.work, Work::One(Cmd(1, _)))),
        "mixed pipeline"
    );
    let head = ready(next(&mut left, &mut q)).unwrap();
    assert!(left.is_none());
    assert!(head.ticket.load() == Ticket::WAITING);
    let deferred = matches!(&head.work, Work::Pipeline { offset: o, count: c, .. }
                             if *o == offset && *c == count);
    let behind = matches!(ready(next(&mut left, &mut q)),
                          Some(w) if matches!(w.work, Work::One(Cmd(2, _))));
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
    p.deadline = Some(sampled_deadline(due));
    let mut q = mpsc::Receiver(Some(one(2)), None);
    let mut left = None;
    let group = gather(p, &mut left, &mut q);
    let alone = group.len() == 1
        && group.within_capacity()
        && matches!(group.first(), Some(w) if
            matches!(w.work, Work::Pipeline {offset: 3, count: 1, ..}) &&
            w.ticket.load() == Ticket::SENT);
    let behind = matches!(q.try_recv(), Ok(w) if matches!(w.work, Work::One(Cmd(2, _))));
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
    ANSWER.store(0, Ordering::Relaxed);
    p.reply = Open(true);
    p.deadline = Some(Instant(due));
    let mut q = mpsc::Receiver(Some(one(2)), None);
    let mut left = None;
    let group = gather(p, &mut left, &mut q);
    assert!(ANSWER.load(Ordering::Relaxed) == 1);
    let alone = group.len() == 1
        && group.within_capacity()
        && matches!(group.first(), Some(w) if matches!(w.work, Work::One(Cmd(2, _))));
    assert!(
        alone && left.is_none() && q.try_recv().is_err(),
        "lost pipeline boundary"
    );
    kani::cover!(due == 1, "pipeline at cutoff");
    kani::cover!(due == 0, "expired pipeline");
}

// A cancelled follower must not consume a reply group. The handle and queued
// item share one static ticket word, preserving this check without Arc/Rc
// allocation in the single-threaded fixture.
#[kani::proof]
#[kani::unwind(3)]
fn follower() {
    let cancelled: bool = kani::any();
    let due: u8 = kani::any();
    SHARED_TICKET.store(0, Ordering::Relaxed);
    ANSWER.store(0, Ordering::Relaxed);
    let mut b = one(2);
    b.ticket = SharedState::Observed;
    b.reply = Open(true);
    b.deadline = Some(sampled_deadline(due));
    let caller = SharedState::Observed;
    if cancelled {
        assert!(!caller.has_sent());
    }
    let mut q = mpsc::Receiver(Some(b), None);
    let mut left = None;
    let group = gather(one(1), &mut left, &mut q);
    let sent = !cancelled && Instant::now() < Instant(due);
    let at_deadline = !cancelled && due == 1;
    let classified = caller.has_sent();
    assert!(
        group.len() == 1 + usize::from(sent)
            && group.within_capacity()
            && group.first().is_some_and(|w| fifo_tag(w) == 1)
            && group.get(1).map(fifo_tag) == sent.then_some(2)
            && left.is_none()
            && q.try_recv().is_err()
            && classified == sent
            && ANSWER.load(Ordering::Relaxed) == u8::from(!sent),
        "wrong second admission"
    );
    let cancelled_live = cancelled && due > 1;
    kani::cover!(sent, "both accepted");
    kani::cover!(at_deadline, "second at deadline");
    kani::cover!(cancelled_live, "cancelled follower");
}
