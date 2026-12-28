// Four independently chosen settlement attempts against the same real word.
#[kani::proof]
#[kani::unwind(5)]
fn ticket() {
    let word = Arc::new(Ticket::default());
    let caller = connection(&word);
    let attempts: [bool; 4] = kani::any();
    let mut sends = 0;
    for send in attempts {
        if send {
            sends += u8::from(word.settle(Ticket::SENT));
        } else {
            assert!(caller.has_sent() == attempts[0], "incorrect ambiguity");
        }
        assert!(sends == u8::from(attempts[0]), "dispatch count diverged");
        assert!(
            word.0.load(Ordering::Acquire) == if attempts[0] { 1 } else { 2 },
            "ticket lost the winner"
        );
    }
    assert!(caller.has_sent() == (sends == 1), "incorrect ambiguity");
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
    assert!(group.len() == usize::from(expected), "wrong admission");
    assert!(left.is_none());
    let state = if expected {
        Ticket::SENT
    } else if cancelled {
        Ticket::GIVEN_UP
    } else {
        Ticket::WAITING
    };
    assert!(
        ticket.0.load(Ordering::Acquire) == state,
        "changed claim on refusal"
    );
    assert!(
        caller.has_sent() == expected,
        "wrong timeout classification"
    );
    assert!(caller.has_sent() == expected);
    let result = answer.take();
    if !expected && !closed {
        assert!(matches!(result, Some(Err(RedisError::Timeout))));
    } else {
        assert!(result.is_none());
    }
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
    assert!(polls.get() == 1, "repolled the handoff");
    assert!(
        first
            == if pending {
                Poll::Pending
            } else {
                Poll::Ready(17)
            }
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
    assert!(!caller.has_sent(), "stale ticket before first poll");
    assert!(word.0.load(Ordering::Acquire) == u8::from(prior_send));
    kani::cover!(prior_send, "sent predecessor");
    kani::cover!(!prior_send, "unsettled predecessor");
}

#[kani::proof]
#[kani::unwind(4)]
fn pipeline_range() {
    let offset: usize = kani::any();
    let first = kani::any();
    let second = kani::any();
    let work = Work::Pipeline {
        pipeline: Pipeline::with_capacity(0),
        offset,
        count: 2,
    };
    let mux = MultiplexedConnection(Some(offset), first, second);
    let groups = ready(request(mux, vec![work])).unwrap();
    assert!(groups.len() == 1 && groups[0].len() == 2);
    assert!(groups[0][0] == first && groups[0][1] == second);
    kani::cover!(offset == 0 && first != second, "full range");
    kani::cover!(offset == 1 && first != second, "skip one");
}

#[kani::proof]
#[kani::unwind(4)]
fn coalesced() {
    let a: u8 = kani::any();
    let b: u8 = kani::any();
    let work = vec![Work::One(Cmd(a, 0)), Work::One(Cmd(b, 0))];
    let groups = ready(request(MultiplexedConnection(None, a, b), work)).unwrap();
    assert!(groups.len() == 2 && groups[0].len() == 1 && groups[1].len() == 1);
    assert!(
        groups[0][0] == a && groups[1][0] == b,
        "changed answer order"
    );
    kani::cover!(a != b, "distinct singletons");
    kani::cover!(a == b, "identical singletons");
}

// A cancelled second single must not consume a slot in the outbound group.
#[kani::proof]
#[kani::unwind(3)]
fn follower() {
    let cancelled: bool = kani::any();
    let mut b = one(2);
    let caller = connection(&b.ticket);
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
    assert!(
        group.len() == 1 + usize::from(sent),
        "wrong second admission"
    );
    assert!(tag(&group[0]) == 1);
    assert!(!sent || tag(&group[1]) == 2);
    assert!(caller.has_sent() == sent);
    kani::cover!(sent, "both accepted");
    kani::cover!(!cancelled && due == 1, "second at deadline");
    kani::cover!(cancelled && due > 1, "cancelled follower");
}
