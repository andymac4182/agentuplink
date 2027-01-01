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
    let cover_driver_then_cancel = attempts[0] && !attempts[1];
    let cover_cancellation_then_driver = !attempts[0] && attempts[1];
    let cover_two_dispatch_attempts = attempts[0] && attempts[1];
    let cover_repeated_classification = !attempts[0] && !attempts[1];
    kani::cover!(cover_driver_then_cancel, "driver then cancellation");
    kani::cover!(cover_cancellation_then_driver, "cancellation then driver");
    kani::cover!(cover_two_dispatch_attempts, "two dispatch attempts");
    kani::cover!(cover_repeated_classification, "repeated classification");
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
    // Only the head can be admitted from an otherwise empty queue.
    assert!(group.len() <= 1);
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
    let cover_unbounded = expected && due.is_none();
    let cover_before = expected && due == Some(2);
    let cover_equal = !closed && !cancelled && due == Some(1);
    let cover_after = !closed && !cancelled && due == Some(0);
    let cover_cancelled = !closed && cancelled && due.is_none();
    let cover_closed = closed && !cancelled && due.is_none();
    kani::cover!(cover_unbounded, "unbounded");
    kani::cover!(cover_before, "before");
    kani::cover!(cover_equal, "equal");
    kani::cover!(cover_after, "after");
    kani::cover!(cover_cancelled, "cancelled");
    kani::cover!(cover_closed, "closed");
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
    let replies = proof_vec![
        oneshot::Sender {
            closed: gone_a,
            slot: Some(Rc::clone(&a)),
        },
        oneshot::Sender {
            closed: gone_b,
            slot: Some(Rc::clone(&b)),
        },
    ];
    assert!(distribute(replies, Ok(proof_vec![x, y])));
    assert!(
        a.take() == (!gone_a).then_some(Ok(x)) && b.take() == (!gone_b).then_some(Ok(y)),
        "reply moved to another owner"
    );
    let cover_distinct_answers = !gone_a && !gone_b && x != y;
    let cover_first_gone = gone_a && !gone_b && x != y;
    let cover_last_gone = !gone_a && gone_b && x != y;
    let cover_both_gone = gone_a && gone_b;
    kani::cover!(cover_distinct_answers, "distinct answers");
    kani::cover!(cover_first_gone, "first gone");
    kani::cover!(cover_last_gone, "last gone");
    kani::cover!(cover_both_gone, "both gone");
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
    let cover_atomic_at_cutoff = atomic && w.deadline == Some(Instant(1));
    let cover_live_ordinary = ordinary && w.deadline == Some(Instant(2));
    let cover_unbounded_atomic = atomic && w.deadline.is_none();
    let cover_unbounded_ordinary = ordinary && w.deadline.is_none();
    kani::cover!(cover_atomic_at_cutoff, "atomic at cutoff");
    kani::cover!(cover_live_ordinary, "live ordinary");
    kani::cover!(cover_unbounded_atomic, "unbounded atomic");
    kani::cover!(cover_unbounded_ordinary, "unbounded ordinary");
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
        answers: proof_vec![Value::Exec(exec)],
    };
    let groups = ready(request(mux, proof_vec![work]));
    let exact =
        matches!(groups.as_deref(), Ok([values]) if values.as_slice() == [Value::Exec(exec)]);
    assert!(exact, "atomic pipeline result");
    let cover_distinct_exec = exact && exec[0] != exec[1];
    let cover_identical_exec = exact && exec[0] == exec[1];
    kani::cover!(cover_distinct_exec, "two distinct EXEC members");
    kani::cover!(cover_identical_exec, "two identical EXEC members");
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
        answers: proof_vec![Tag(a), Tag(b), Tag(c), Tag(d)],
    };
    let groups = ready(request(mux, proof_vec![work]));
    let exact = matches!(groups.as_deref(), Ok([values]) if values.as_slice() == [Tag(a), Tag(b), Tag(c), Tag(d)]);
    assert!(exact, "ordinary pipeline result");
    let cover_four_distinct_values = exact && a < b && b < c && c < d;
    let cover_four_identical_values = exact && a == b && b == c && c == d;
    kani::cover!(cover_four_distinct_values, "four distinct values");
    kani::cover!(cover_four_identical_values, "four identical values");
}

#[kani::proof]
#[kani::unwind(5)]
fn coalesced() {
    let a: u8 = kani::any();
    let b: u8 = kani::any();
    let work = proof_vec![Work::One(Cmd(a, 0)), Work::One(Cmd(b, 0))];
    let mux = MultiplexedConnection {
        expected: Pipeline {
            cmds: [a, b, 0, 0],
            len: 2,
            atomic: false,
            capacity: 2,
        },
        offset: 0,
        count: 2,
        answers: proof_vec![Value::Tag(a), Value::Tag(b)],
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
    let replies = proof_vec![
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
    assert!(distribute(replies, Ok(proof_vec![x, y, z])));
    let exact = a.take() == Some(Ok(x))
        && b.take() == (!closed).then_some(Ok(y))
        && c.take() == Some(Ok(z));
    assert!(exact, "middle receiver shifted replies");
    let cover_cancelled_middle = exact && closed && x < y && y < z;
    let cover_three_live_receivers = exact && !closed && x < y && y < z;
    kani::cover!(cover_cancelled_middle, "cancelled middle of three");
    kani::cover!(cover_three_live_receivers, "three live receivers");
}

#[kani::proof]
#[kani::unwind(5)]
fn live_carrier() {
    let lost = kani::any();
    let trace = carrier::trace(kani::any(), lost);
    assert!(trace == [true; 4], "carrier forwarding");
    kani::cover!(lost, "transport error");
    kani::cover!(!lost, "transport reply");
}
