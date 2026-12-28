// Four independently chosen settlement attempts against the same real word.
#[kani::proof]
#[kani::unwind(5)]
fn ticket() {
    let word = Arc::new(Ticket::default());
    let caller = connection(&word);
    let attempts: [bool; 4] = kani::any();
    let mut sends = 0;
    // Keep taking every observation, including on a mutant. One assertion
    // compares the full trace so one bad transition cannot cascade.
    let mut exact = true;
    for send in attempts {
        if send {
            sends += u8::from(word.settle(Ticket::SENT));
        } else {
            exact &= caller.has_sent() == attempts[0];
        }
        exact &= sends == u8::from(attempts[0]);
        exact &= word.0.load(Ordering::Acquire) == if attempts[0] { 1 } else { 2 };
    }
    exact &= caller.has_sent() == (sends == 1);
    assert!(exact, "ticket trace diverged");
    kani::cover!(attempts[0] && !attempts[1], "driver then cancellation");
    kani::cover!(!attempts[0] && attempts[1], "cancellation then driver");
    kani::cover!(attempts[0] && attempts[1], "two dispatch attempts");
    kani::cover!(!attempts[0] && !attempts[1], "repeated classification");
}

#[kani::proof]
#[kani::unwind(3)]
fn admission() {
    let mut w = one(42);
    let ticket = Arc::clone(&w.ticket);
    let caller = connection(&ticket);
    let closed: bool = kani::any();
    let cancelled: bool = kani::any();
    let due: Option<u8> = kani::any();
    w.reply.closed = closed;
    w.deadline = due.map(Instant);
    let answer = w.reply.observe();
    if cancelled {
        assert!(!caller.has_sent());
    }
    let mut left = None;
    let group = gather(w, &mut left, &mut mpsc::Receiver(None, None));
    let expected = !closed && !cancelled && !matches!(due, Some(0 | 1));
    assert!(left.is_none());
    let state = if expected {
        Ticket::SENT
    } else if cancelled {
        Ticket::GIVEN_UP
    } else {
        Ticket::WAITING
    };
    let claim = ticket.0.load(Ordering::Acquire);
    let classifications = [caller.has_sent(), caller.has_sent()];
    let timeout = (!expected && !closed).then_some(Err(RedisError::Timeout));
    assert!(
        group.len() == usize::from(expected)
            && claim == state
            && classifications == [expected; 2]
            && answer.take() == timeout,
        "wrong admission"
    );
    kani::cover!(expected && due.is_none(), "unbounded");
    kani::cover!(expected && due == Some(2), "before");
    kani::cover!(!closed && !cancelled && due == Some(1), "equal");
    kani::cover!(!closed && !cancelled && due == Some(0), "after");
    kani::cover!(!closed && cancelled && due.is_none(), "cancelled");
    kani::cover!(closed && !cancelled && due.is_none(), "closed");
}

// One byte identifies a whole answer group. A failed send still consumes it.
#[kani::proof]
#[kani::unwind(4)]
fn reply_pair() {
    let gone_a: bool = kani::any();
    let gone_b: bool = kani::any();
    let a = Rc::default();
    let b = Rc::default();
    let x: u8 = kani::any();
    let y: u8 = kani::any();
    let replies = vec![
        oneshot::Sender {
            closed: gone_a,
            slot: Some(Rc::clone(&a)),
        },
        oneshot::Sender {
            closed: gone_b,
            slot: Some(Rc::clone(&b)),
        },
    ];
    assert!(distribute(replies, Ok(vec![x, y])));
    assert!(
        a.take() == (!gone_a).then_some(Ok(x)) && b.take() == (!gone_b).then_some(Ok(y)),
        "reply moved to another owner"
    );
    kani::cover!(!gone_a && !gone_b && x != y, "distinct answers");
    kani::cover!(gone_a && !gone_b && x != y, "first gone");
    kani::cover!(!gone_a && gone_b && x != y, "last gone");
    kani::cover!(gone_a && gone_b, "both gone");
}

#[kani::proof]
#[kani::unwind(3)]
fn first_poll() {
    let pending: bool = kani::any();
    let polls = Cell::new(0u8);
    let mut inner = std::pin::pin!(poll_fn(|_| {
        polls.set(polls.get() + 1);
        if pending && polls.get() == 1 {
            Poll::Pending
        } else {
            Poll::Ready(17)
        }
    }));
    let first = ready(poll_once(inner.as_mut()));
    let expected = if pending {
        Poll::Pending
    } else {
        Poll::Ready(17)
    };
    assert!(
        polls.get() == 1 && first == expected,
        "repolled the handoff"
    );
    kani::cover!(first.is_pending(), "pending handoff");
    kani::cover!(first.is_ready(), "immediate completion");
}

#[kani::proof]
#[kani::unwind(4)]
fn reset() {
    let word = Arc::new(Ticket::default());
    let mut caller = connection(&word);
    let prior_send: bool = kani::any();
    if prior_send {
        assert!(word.settle(Ticket::SENT));
    }
    let due = Instant(kani::any());
    caller.send_before(due);
    assert!(caller.deadline == Some(due));
    let sent = caller.has_sent();
    assert!(
        !sent && word.0.load(Ordering::Acquire) == u8::from(prior_send),
        "stale ticket before first poll"
    );
    kani::cover!(prior_send, "sent predecessor");
    kani::cover!(!prior_send, "unsettled predecessor");
}

// The mailbox accepts one item. The unanswered oneshot keeps ask pending
// until we drop its caller and inspect the exact submitted fields.
fn submission(caller: &BatchedConnection) -> Waiting {
    match &caller.carrier {
        Carrier::Batches(b) => {
            let w = b.commands.slot.take().unwrap();
            assert!(
                Arc::ptr_eq(&w.ticket, &b.ticket),
                "queued a different ticket"
            );
            w
        }
        Carrier::Transport(never) => match *never {},
    }
}

#[kani::proof]
#[kani::unwind(4)]
fn adapter_single() {
    let mut caller = connection(&Arc::default());
    let due: Option<u8> = kani::any();
    if let Some(t) = due {
        caller.send_before(Instant(t));
    }
    let cmd = Cmd(kani::any(), 0);
    let mut answer = caller.req_packed_command(&cmd);
    assert!(ready(poll_once(answer.as_mut())).is_pending());
    drop(answer);
    let w = submission(&caller);
    assert!(matches!(w.work, Work::One(got) if got == cmd));
    assert!(w.deadline == due.map(Instant), "single adapter deadline");
    kani::cover!(w.deadline.is_none(), "unbounded single");
    kani::cover!(w.deadline == Some(Instant(1)), "single at cutoff");
    kani::cover!(w.deadline == Some(Instant(2)), "live single");
}

#[kani::proof]
#[kani::unwind(5)]
fn adapter_pipeline() {
    let mut caller = connection(&Arc::default());
    let due: Option<u8> = kani::any();
    if let Some(t) = due {
        caller.send_before(Instant(t));
    }
    let (input, offset, count) = if kani::any() {
        (Pipeline::atomic(), 3, 1)
    } else {
        (Pipeline::ordinary(), 0, 4)
    };
    let mut answer = caller.req_packed_commands(&input, offset, count);
    assert!(ready(poll_once(answer.as_mut())).is_pending());
    drop(answer);
    let w = submission(&caller);
    assert!(
        matches!(&w.work, Work::Pipeline { pipeline, .. } if *pipeline == input),
        "pipeline adapter commands"
    );
    assert!(
        matches!(w.work, Work::Pipeline { offset: start, .. } if start == offset),
        "pipeline adapter offset"
    );
    assert!(
        matches!(w.work, Work::Pipeline { count: len, .. } if len == count),
        "pipeline adapter count"
    );
    assert!(w.deadline == due.map(Instant), "pipeline adapter deadline");
    let atomic =
        matches!(&w.work, Work::Pipeline { pipeline, offset: 3, count: 1 } if pipeline.atomic);
    let ordinary =
        matches!(&w.work, Work::Pipeline { pipeline, offset: 0, count: 4 } if !pipeline.atomic);
    kani::cover!(atomic && w.deadline == Some(Instant(1)), "atomic at cutoff");
    kani::cover!(ordinary && w.deadline == Some(Instant(2)), "live ordinary");
    kani::cover!(atomic && w.deadline.is_none(), "unbounded atomic");
    kani::cover!(ordinary && w.deadline.is_none(), "unbounded ordinary");
}

#[kani::proof]
#[kani::unwind(5)]
fn atomic_pipeline() {
    let exec: [u8; 2] = kani::any();
    let work = Work::Pipeline {
        pipeline: Pipeline::atomic(),
        offset: 3,
        count: 1,
    };
    let mux = MultiplexedConnection {
        expected: Pipeline::atomic(),
        offset: 3,
        count: 1,
        answers: vec![Value::Exec(exec)],
    };
    let groups = ready(request(mux, vec![work]));
    let exact =
        matches!(groups.as_deref(), Ok([values]) if values.as_slice() == [Value::Exec(exec)]);
    assert!(exact, "atomic pipeline result");
    kani::cover!(exact && exec[0] != exec[1], "two distinct EXEC members");
    kani::cover!(exact && exec[0] == exec[1], "two identical EXEC members");
}

#[kani::proof]
#[kani::unwind(6)]
fn ordinary_pipeline() {
    use Value::Tag;
    let [a, b, c, d]: [u8; 4] = kani::any();
    let work = Work::Pipeline {
        pipeline: Pipeline::ordinary(),
        offset: 0,
        count: 4,
    };
    let mux = MultiplexedConnection {
        expected: Pipeline::ordinary(),
        offset: 0,
        count: 4,
        answers: vec![Tag(a), Tag(b), Tag(c), Tag(d)],
    };
    let groups = ready(request(mux, vec![work]));
    let exact = matches!(groups.as_deref(), Ok([values]) if values.as_slice() == [Tag(a), Tag(b), Tag(c), Tag(d)]);
    assert!(exact, "ordinary pipeline result");
    kani::cover!(exact && a < b && b < c && c < d, "four distinct values");
    kani::cover!(exact && a == b && b == c && c == d, "four identical values");
}

#[kani::proof]
#[kani::unwind(5)]
fn coalesced() {
    let a: u8 = kani::any();
    let b: u8 = kani::any();
    let work = vec![Work::One(Cmd(a, 0)), Work::One(Cmd(b, 0))];
    let mux = MultiplexedConnection {
        expected: Pipeline {
            cmds: [a, b, 0, 0],
            len: 2,
            atomic: false,
            capacity: 2,
        },
        offset: 0,
        count: 2,
        answers: vec![Value::Tag(a), Value::Tag(b)],
    };
    let groups = ready(request(mux, work)).unwrap();
    assert!(groups.len() == 2 && groups[0].len() == 1 && groups[1].len() == 1);
    assert!(
        groups[0][0] == Value::Tag(a) && groups[1][0] == Value::Tag(b),
        "changed answer order"
    );
    kani::cover!(a != b, "distinct singletons");
    kani::cover!(a == b, "identical singletons");
}

// B can go away after dispatch. Its group must be popped even on a failed
// send, so both surviving owners still see their own answer.
#[kani::proof]
#[kani::unwind(5)]
fn reply_three() {
    let [x, y, z]: [u8; 3] = kani::any();
    let closed: bool = kani::any();
    let [a, b, c] = [Rc::default(), Rc::default(), Rc::default()];
    let replies = vec![
        oneshot::Sender {
            closed: false,
            slot: Some(Rc::clone(&a)),
        },
        oneshot::Sender {
            closed,
            slot: Some(Rc::clone(&b)),
        },
        oneshot::Sender {
            closed: false,
            slot: Some(Rc::clone(&c)),
        },
    ];
    assert!(distribute(replies, Ok(vec![x, y, z])));
    let exact = a.take() == Some(Ok(x))
        && b.take() == (!closed).then_some(Ok(y))
        && c.take() == Some(Ok(z));
    assert!(exact, "middle receiver shifted replies");
    kani::cover!(
        exact && closed && x < y && y < z,
        "cancelled middle of three"
    );
    kani::cover!(exact && !closed && x < y && y < z, "three live receivers");
}

// A cancelled second single must not consume a slot in the outbound group.
#[kani::proof]
#[kani::unwind(3)]
fn follower() {
    let cancelled: bool = kani::any();
    let mut b = one(2);
    let caller = connection(&b.ticket);
    let answer = b.reply.observe();
    let due: u8 = kani::any();
    b.deadline = Some(Instant(due));
    if cancelled {
        assert!(!caller.has_sent());
    }
    let mut q = mpsc::Receiver(Some(b), None);
    let mut left = None;
    let group = gather(one(1), &mut left, &mut q);
    let sent = !cancelled && due > 1;
    assert!(left.is_none() && ready(next(&mut left, &mut q)).is_none());
    let classified = caller.has_sent();
    assert!(
        group.len() == 1 + usize::from(sent)
            && group.first().map(tag) == Some(1)
            && group.get(1).map(tag) == sent.then_some(2)
            && classified == sent
            && answer.take() == (!sent).then_some(Err(RedisError::Timeout)),
        "wrong second admission"
    );
    kani::cover!(sent, "both accepted");
    kani::cover!(!cancelled && due == 1, "second at deadline");
    kani::cover!(cancelled && due > 1, "cancelled follower");
}
