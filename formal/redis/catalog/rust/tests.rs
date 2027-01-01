fn batches(conn: &mut BatchedConnection) -> &mut Batches {
    let Carrier::Batches(b) = &mut conn.carrier else {
        unreachable!()
    };
    b
}

#[test]
fn first_poll_replaces_the_predecessor_even_if_capacity_never_arrives() {
    let prior = Arc::new(Ticket::default());
    assert!(prior.settle(Ticket::SENT));
    let mut handle = connection(&prior);
    // Creating and dropping the future does not execute its body.
    drop(batches(&mut handle).ask(None, || panic!("unpolled")));
    assert!(handle.has_sent());
    handle.send_before(Instant(2));
    let b = batches(&mut handle);
    assert_eq!(b.ticket.0.load(Ordering::Acquire), Ticket::WAITING);
    let reset = b.ticket.clone();
    b.commands.blocked = true;
    {
        let ask = b.ask(Some(Instant(2)), || panic!("no capacity"));
        let mut ask = std::pin::pin!(ask);
        assert!(ready(poll_once(ask.as_mut())).is_pending());
    }
    assert!(!Arc::ptr_eq(&b.ticket, &reset));
    assert!(b.commands.slot.take().is_none());
    assert!(!handle.has_sent());
    assert_eq!(prior.0.load(Ordering::Acquire), Ticket::SENT);
}

#[test]
fn the_last_polled_ask_owns_the_ticket_across_both_cancellation_orders() {
    for driver_wins in [true, false] {
        let mut handle = connection(&Arc::default());
        handle.send_before(Instant(2));
        let deadline = handle.deadline;
        let b = batches(&mut handle);
        let mailbox = b.commands.slot.clone();
        let ticket;
        {
            let ask = b.ask(deadline, || Work::One(Cmd(5, 0)));
            let mut ask = std::pin::pin!(ask);
            assert!(ready(poll_once(ask.as_mut())).is_pending());
            let queued = mailbox.take().unwrap();
            assert!(queued.deadline == deadline);
            ticket = queued.ticket.clone();
            if driver_wins {
                assert_eq!(gather(queued, &mut None, &mut queue(vec![])).len(), 1);
            } else {
                mailbox.set(Some(queued));
            }
        }
        assert!(Arc::ptr_eq(&b.ticket, &ticket));
        assert_eq!(handle.has_sent(), driver_wins);
        if !driver_wins {
            let queued = mailbox.take().unwrap();
            assert!(queued.reply.is_closed());
            assert!(gather(queued, &mut None, &mut queue(vec![])).is_empty());
        }
        assert_eq!(handle.has_sent(), driver_wins);
        assert!(!ticket.settle(Ticket::SENT));
    }
}

#[test]
fn deferred_pipeline_is_one_range_between_two_groups_of_singles() {
    for offset in 0..=3 {
        for count in 0..=3 - offset {
            let mut p = pipeline(offset, count);
            let Work::Pipeline { pipeline, .. } = &mut p.work else {
                unreachable!()
            };
            let values = [30, 31, 32];
            pipeline.cmds = values.map(|id| Cmd(id, 0)).into();
            let mut items = vec![one(1), one(2), p, one(4)];
            let replies: Vec<_> = items.iter_mut().map(|w| w.reply.observe()).collect();
            let mut q = queue(items);
            let mut left = None;
            let mut calls = vec![];
            while let Some(first) = ready(next(&mut left, &mut q)) {
                let batch = gather(first, &mut left, &mut q);
                let mux = MultiplexedConnection::default();
                assert!(ready(send(mux.clone(), batch)));
                calls.push(mux.accepted.take().unwrap().1);
            }
            assert_eq!(
                calls,
                [
                    Call::Group(vec![1, 2], 0, 2),
                    Call::Group(values.to_vec(), offset, count),
                    Call::Single(4)
                ]
            );
            let expected = [
                vec![1],
                vec![2],
                values[offset..offset + count].to_vec(),
                vec![4],
            ];
            for (reply, group) in replies.iter().zip(expected) {
                assert_eq!(
                    reply.take(),
                    Some(Ok(group.into_iter().map(Value::Tag).collect()))
                );
            }
        }
    }
}

#[test]
fn deferred_deadline_is_sampled_when_reconsidered() {
    CLOCK.set(1);
    let mut p = pipeline(1, 2);
    p.deadline = Some(Instant(2));
    let caller = connection(&p.ticket);
    let answer = p.reply.observe();
    let mut q = queue(vec![p, one(3)]);
    let mut left = None;
    let group = gather(one(1), &mut left, &mut q);
    assert_eq!(group.len(), 1);
    assert!(answer.take().is_none());
    CLOCK.set(2);
    let first = ready(next(&mut left, &mut q)).unwrap();
    let group = gather(first, &mut left, &mut q);
    assert_eq!(group.len(), 1);
    assert_eq!(tag(&group[0]), 3);
    assert_eq!(answer.take(), Some(Err(RedisError::Timeout)));
    assert!(!caller.has_sent());
    assert!(left.is_none());
    assert!(q.try_recv().is_err());
}

#[test]
fn deadline_can_pass_before_the_first_poll() {
    CLOCK.set(1);
    let mut w = one(7);
    w.deadline = Some(Instant(2));
    let caller = connection(&w.ticket);
    let mut follower = one(8);
    follower.deadline = w.deadline;
    let second = connection(&follower.ticket);
    // A returns tick 1 from now(). B reads tick 2 in the same gather.
    ADVANCE.set(true);
    let batch = gather(w, &mut None, &mut queue(vec![follower]));
    assert!(caller.has_sent());
    assert!(!second.has_sent());
    assert_eq!(CLOCK.get(), 2);
    let mux = MultiplexedConnection::default();
    let mut future = std::pin::pin!(send(mux.clone(), batch));
    assert_eq!(ready(poll_once(future.as_mut())), Poll::Ready(true));
    assert_eq!(mux.accepted.take(), Some((2, Call::Single(7))));
}

#[test]
fn first_poll_order_does_not_force_sink_acceptance_order() {
    CLOCK.set(1);
    let a = one(1);
    let caller = connection(&a.ticket);
    let first = gather(a, &mut None, &mut queue(vec![]));
    let slow = MultiplexedConnection::default();
    slow.pause.set(true);
    let mut sending = std::pin::pin!(send(slow.clone(), first));
    assert!(ready(poll_once(sending.as_mut())).is_pending());
    assert!(slow.accepted.take().is_none());
    assert!(caller.has_sent());
    CLOCK.set(2);
    let fast = slow.clone();
    let next = gather(one(2), &mut None, &mut queue(vec![]));
    assert!(ready(send(fast.clone(), next)));
    assert_eq!(fast.accepted.take(), Some((2, Call::Single(2))));
    CLOCK.set(3);
    assert!(ready(sending));
    assert_eq!(slow.accepted.take(), Some((3, Call::Single(1))));
}

#[test]
fn malformed_groups_at_delivery() {
    use Value::Tag;
    // The pin determines the expected behavior. A short or extra successful
    // result is an intentionally broken synthetic input contract.
    for count in [1, 3] {
        let mut a = one(1);
        let mut b = one(2);
        let first = a.reply.observe();
        let last = b.reply.observe();
        let answers = (1..=count).map(|i| vec![Tag(i)]).collect();
        let kept = distribute(vec![a.reply, b.reply], Ok(answers));
        if CHECKS_COUNTS {
            assert_eq!(
                first.take(),
                Some(Err(RedisError::Parse)),
                "delivered a malformed group list"
            );
            assert_eq!(last.take(), Some(Err(RedisError::Parse)));
            assert!(!kept);
        } else {
            let a = if count == 1 {
                Err(RedisError::Closed)
            } else {
                Ok(vec![Tag(2)])
            };
            assert_eq!(first.take(), Some(a));
            assert_eq!(last.take(), Some(Ok(vec![Tag(count)])));
            assert!(kept);
        }
    }
}

#[test]
fn malformed_pipeline_at_request() {
    for values in [vec![], vec![Value::Exec([7, 8]), Value::Tag(9)]] {
        let mux = MultiplexedConnection {
            malformed: Some(values.clone()),
            ..Default::default()
        };
        let input = Work::Pipeline {
            pipeline: Pipeline {
                cmds: vec![Cmd(21, 0), Cmd(22, 0)],
                atomic: true,
            },
            offset: 3,
            count: 1,
        };
        let expected = if CHECKS_COUNTS {
            Err(RedisError::Parse)
        } else {
            Ok(vec![values])
        };
        assert_eq!(
            ready(request(mux, vec![input])),
            expected,
            "unexpected pipeline length"
        );
    }
}

#[test]
fn count_and_estimated_byte_boundaries_preserve_the_next_item() {
    let mut q = queue((2..=65).map(one).collect());
    let mut left = None;
    let group = gather(one(1), &mut left, &mut q);
    assert_eq!(group.len(), 64);
    assert!(left.is_none());
    assert_eq!(tag(&ready(next(&mut left, &mut q)).unwrap()), 65);
    for extra in [0, 1] {
        let mut q = queue(vec![waiting(Work::One(Cmd(2, BYTES - 32 + extra))), one(3)]);
        let group = gather(one(1), &mut left, &mut q);
        assert_eq!(group.len(), 2 - extra);
        assert_eq!(
            tag(&ready(next(&mut left, &mut q)).unwrap()),
            (3 - extra) as u8
        );
    }
}

#[test]
fn scan_boundary_counts_refusals_and_the_first_item() {
    CLOCK.set(1);
    assert_eq!(QUEUE, 256);
    let mut table = Vec::new();
    for (live, skipped) in [(true, 254), (true, 255), (false, 254), (false, 255)] {
        let mut first = one(0);
        first.reply.closed = !live;
        let mut items = vec![first];
        for i in 0..skipped {
            let mut w = one(2);
            match i % 3 {
                0 => w.reply.closed = true,
                1 => w.deadline = Some(Instant(1)),
                _ => assert!(!connection(&w.ticket).has_sent()),
            }
            items.push(w);
        }
        // A live sentinel is candidate 256 or 257, counting the head.
        items.push(one(1));
        let mut q = queue(items);
        let mut left = None;
        let mut rounds = Vec::new();
        while let Some(first) = ready(next(&mut left, &mut q)) {
            // Only short singles are present. Measure actual consumption
            // from the queue independently of the production counter.
            let available = 1 + q.0.len();
            let group = gather(first, &mut left, &mut q);
            assert!(left.is_none());
            let mut round = vec![available - q.0.len()];
            round.extend(group.iter().map(|item| usize::from(tag(item))));
            rounds.push(round);
        }
        table.push(rounds);
    }
    let expected = if BOUNDED_SCAN {
        vec![
            vec![vec![256, 0, 1]],
            vec![vec![256, 0], vec![1, 1]],
            vec![vec![256, 1]],
            vec![vec![256], vec![1, 1]],
        ]
    } else {
        vec![
            vec![vec![256, 0, 1]],
            vec![vec![257, 0, 1]],
            vec![vec![256, 1]],
            vec![vec![257, 1]],
        ]
    };
    assert_eq!(table, expected, "candidate scan boundary");
    let trace = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("scan.json");
    std::fs::write(trace, format!("{table:?}")).unwrap();
}

#[test]
fn the_same_timeout_has_different_ticket_outcomes() {
    CLOCK.set(1);
    let mut a = one(1);
    let mut b = one(2);
    b.deadline = Some(Instant(1));
    let sent = connection(&a.ticket);
    let refused = connection(&b.ticket);
    let first = a.reply.observe();
    let second = b.reply.observe();
    let group = gather(a, &mut None, &mut queue(vec![b]));
    let replies = group.into_iter().map(|w| w.reply).collect();
    distribute(replies, Err(redis_timeout()));
    assert_eq!(first.take(), Some(Err(RedisError::Timeout)));
    assert_eq!(second.take(), Some(Err(RedisError::Timeout)));
    assert!(sent.has_sent());
    assert!(!refused.has_sent());
}

#[test]
fn all_three_item_queues_keep_the_surviving_tickets_in_order() {
    // Six dispositions per position. The ticket itself identifies the owner.
    CLOCK.set(1);
    let mut table = vec![];
    for case in 0..6u32.pow(3) {
        let mut wanted = vec![];
        let mut items = vec![];
        for i in 0..3 {
            let mode = (case / 6u32.pow(i)) % 6;
            let mut w = one(i as u8 + 1);
            match mode {
                0 => {}
                1 => w = pipeline(0, 0),
                2 => w.work = Work::One(Cmd(i as u8 + 1, BYTES)),
                3 => w.deadline = Some(Instant(1)),
                4 => w.reply.closed = true,
                _ => assert!(!connection(&w.ticket).has_sent()),
            }
            if mode < 3 {
                wanted.push(i as usize);
            }
            items.push(w);
        }
        let ids: Vec<_> = items.iter().map(|w| w.ticket.clone()).collect();
        let mut q = queue(items);
        let mut left = None;
        let mut rounds = vec![];
        while let Some(first) = ready(next(&mut left, &mut q)) {
            let group = gather(first, &mut left, &mut q);
            if group.len() > 1 {
                assert!(group.iter().all(|w| matches!(w.work, Work::One(_))));
                assert!(group.iter().map(|w| w.work.size().unwrap()).sum::<usize>() <= BYTES);
            }
            let round: Vec<_> = group
                .iter()
                .map(|w| {
                    ids.iter()
                        .position(|id| Arc::ptr_eq(id, &w.ticket))
                        .unwrap()
                })
                .collect();
            rounds.push(round);
        }
        assert_eq!(rounds.concat(), wanted, "case {case}");
        table.push(rounds);
    }
    // The full verifier checks these exact boundaries against Lean.
    let trace = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("groups.json");
    std::fs::write(trace, format!("{table:?}")).unwrap();
}

#[test]
fn abandoning_the_last_receiver_after_dispatch_still_pops_its_group() {
    let mut a = connection(&Arc::default());
    let mut b = connection(&Arc::default());
    let qa = batches(&mut a).commands.slot.clone();
    let qb = batches(&mut b).commands.slot.clone();
    let mut fa = Box::pin(batches(&mut a).ask(None, || Work::One(Cmd(1, 0))));
    let mut fb = Box::pin(batches(&mut b).ask(None, || Work::One(Cmd(2, 0))));
    assert!(ready(poll_once(fa.as_mut())).is_pending());
    assert!(ready(poll_once(fb.as_mut())).is_pending());
    let mut q = queue(vec![qb.take().unwrap()]);
    let group = gather(qa.take().unwrap(), &mut None, &mut q);
    assert_eq!(group.len(), 2);
    drop(fb);
    assert!(group[1].reply.is_closed() && b.has_sent());
    assert!(ready(send(MultiplexedConnection::default(), group)));
    assert_eq!(ready(fa), Ok(vec![Value::Tag(1)]));
    assert!(a.has_sent());
}

// These polls enter the extracted ConnectionLike impl and Batches::ask.
// Inspect exactly what was queued before passing it to the real gather.
fn enqueue_single<'a>(
    conn: &'a mut BatchedConnection,
    cmd: &'a Cmd,
    due: u8,
) -> (Waiting, RedisFuture<'a, Value>) {
    conn.send_before(Instant(due));
    let slot = batches(conn).commands.slot.clone();
    let mut answer = conn.req_packed_command(cmd);
    assert!(ready(poll_once(answer.as_mut())).is_pending());
    let w = slot.take().unwrap();
    assert_eq!(w.deadline, Some(Instant(due)), "single adapter deadline");
    assert!(matches!(&w.work, Work::One(got) if got == cmd));
    (w, answer)
}

fn enqueue_pipeline<'a>(
    conn: &'a mut BatchedConnection,
    input: &'a Pipeline,
    offset: usize,
    count: usize,
    due: u8,
) -> (Waiting, RedisFuture<'a, Vec<Value>>) {
    conn.send_before(Instant(due));
    let slot = batches(conn).commands.slot.clone();
    let mut answer = conn.req_packed_commands(input, offset, count);
    assert!(ready(poll_once(answer.as_mut())).is_pending());
    let w = slot.take().unwrap();
    assert_eq!(w.deadline, Some(Instant(due)), "pipeline adapter deadline");
    let Work::Pipeline {
        pipeline,
        offset: start,
        count: len,
    } = &w.work
    else {
        panic!("adapter lost the pipeline")
    };
    assert_eq!(pipeline, input, "pipeline adapter commands");
    assert_eq!(*start, offset, "pipeline adapter offset");
    assert_eq!(*len, count, "pipeline adapter count");
    (w, answer)
}

fn check_boundary(
    input: Pipeline,
    offset: usize,
    count: usize,
    expected_call: Call,
    wire: [Value; 4],
    expected: Vec<Value>,
) {
    use Value::Tag;
    CLOCK.set(1);
    let [mut a, mut b, mut c, mut p, mut sentinel] =
        std::array::from_fn(|_| connection(&Arc::default()));
    assert_eq!(p.get_db(), 7);
    let (wa, fa) = enqueue_single(&mut a, &Cmd(11, 0), 2);
    let (wb, fb) = enqueue_single(&mut b, &Cmd(12, 0), 3);
    let (wc, fc) = enqueue_single(&mut c, &Cmd(13, 0), 4);
    let (wp, mut fp) = enqueue_pipeline(&mut p, &input, offset, count, 5);
    let (ws, mut fs) = enqueue_single(&mut sentinel, &Cmd(99, 0), 6);
    let stream: Stream = Rc::new(Cell::new(
        [Tag(101), Tag(102), Tag(103)]
            .into_iter()
            .chain(wire)
            .chain([Tag(250)])
            .collect(),
    ));
    let mux = MultiplexedConnection {
        stream: Some(stream.clone()),
        ..Default::default()
    };
    let mut q = queue(vec![wb, wc, wp, ws]);
    let mut left = None;
    let singles = gather(wa, &mut left, &mut q);
    assert_eq!(singles.iter().map(tag).collect::<Vec<_>>(), [11, 12, 13]);
    assert_eq!(
        left.as_ref().unwrap().ticket.0.load(Ordering::Acquire),
        Ticket::WAITING
    );

    // Cancel B only after A, B and C have all been claimed.
    drop(fb);
    assert!(b.has_sent() && singles[1].reply.is_closed());
    assert!(ready(send(mux.clone(), singles)));
    assert_eq!(
        mux.accepted.take(),
        Some((1, Call::Group(vec![11, 12, 13], 0, 3)))
    );
    assert_eq!(ready(fa), Ok(Tag(101)), "middle cancellation shifted A");
    assert_eq!(ready(fc), Ok(Tag(103)), "middle cancellation shifted C");
    assert!(a.has_sent() && c.has_sent());
    assert!(ready(poll_once(fp.as_mut())).is_pending());
    assert!(ready(poll_once(fs.as_mut())).is_pending());

    let first = ready(next(&mut left, &mut q)).unwrap();
    let batch = gather(first, &mut left, &mut q);
    assert_eq!(batch.len(), 1);
    let kept = ready(send(mux.clone(), batch));
    assert_eq!(
        mux.accepted.take(),
        Some((1, expected_call)),
        "request pipeline range"
    );
    assert_eq!(ready(fp), Ok(expected), "pipeline result");
    assert!(kept);
    assert!(p.has_sent());
    assert!(ready(poll_once(fs.as_mut())).is_pending());

    let last = ready(next(&mut left, &mut q)).unwrap();
    let batch = gather(last, &mut left, &mut q);
    assert_eq!(batch.len(), 1);
    assert!(ready(send(mux.clone(), batch)));
    assert_eq!(mux.accepted.take(), Some((1, Call::Single(99))));
    assert_eq!(ready(fs), Ok(Tag(250)), "sentinel result");
    assert!(sentinel.has_sent());
    assert!(stream.take().is_empty());
    assert!(ready(next(&mut left, &mut q)).is_none());
}

#[test]
fn atomic_adapter_returns_one_exec_then_the_sentinel() {
    use Value::{Exec, MultiOk, Queued};
    check_boundary(
        Pipeline {
            cmds: vec![Cmd(21, 0), Cmd(22, 0)],
            atomic: true,
        },
        3,
        1,
        Call::Atomic(vec![21, 22], 3, 1),
        [MultiOk, Queued, Queued, Exec([201, 202])],
        vec![Exec([201, 202])],
    );
}

#[test]
fn ordinary_adapter_returns_four_values_then_the_sentinel() {
    use Value::Tag;
    check_boundary(
        Pipeline {
            cmds: [31, 32, 33, 34].map(|id| Cmd(id, 0)).into(),
            atomic: false,
        },
        0,
        4,
        Call::Group(vec![31, 32, 33, 34], 0, 4),
        [Tag(211), Tag(212), Tag(213), Tag(214)],
        vec![Tag(211), Tag(212), Tag(213), Tag(214)],
    );
}

#[test]
fn both_adapter_deadlines_refuse_at_the_sample() {
    CLOCK.set(1);
    let mut a = connection(&Arc::default());
    let mut p = connection(&Arc::default());
    let input = Pipeline {
        cmds: vec![Cmd(21, 0), Cmd(22, 0)],
        atomic: true,
    };
    let (wa, fa) = enqueue_single(&mut a, &Cmd(11, 0), 1);
    let (wp, fp) = enqueue_pipeline(&mut p, &input, 3, 1, 1);
    let mut left = None;
    let mut q = queue(vec![wp]);
    assert!(gather(wa, &mut left, &mut q).is_empty());
    assert!(ready(next(&mut left, &mut q)).is_none());
    assert_eq!(ready(fa), Err(RedisError::Timeout));
    assert_eq!(ready(fp), Err(RedisError::Timeout));
    assert!(!a.has_sent() && !p.has_sent());
}

#[test]
fn live_carrier() {
    for deadline in 0..=u8::MAX {
        for lost in [false, true] {
            let trace = carrier::trace([1, 2, 3, 4, deadline, 5], lost);
            assert_eq!(trace, [true; 4], "carrier forwarding");
        }
    }
}
