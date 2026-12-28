// Single-threaded fixtures for the deterministic tests. One queue slot,
// explicit polls, no scheduling or I/O.
thread_local! {
    static CLOCK: Cell<u8> = const { Cell::new(1) };
    static ADVANCE: Cell<bool> = const { Cell::new(false) };
}

#[derive(Debug, PartialEq, Eq)]
enum Call {
    Single(u8),
    Group(Vec<u8>, usize, usize),
    Atomic(Vec<u8>, usize, usize),
}

// A shared stream of scripted top-level answers. No request arguments or
// command tags are used to create them. A later call sees any leftovers.
type Stream = Rc<Cell<std::collections::VecDeque<Value>>>;

#[derive(Clone, Default)]
struct MultiplexedConnection {
    // Clones share one recorder. The tick marks actual acceptance
    // by this synthetic sink, distinct from dispatch or the first poll.
    accepted: Rc<Cell<Option<(u8, Call)>>>,
    pause: Rc<Cell<bool>>,
    stream: Option<Stream>,
    // Inject an invalid successful return independently of the request.
    malformed: Option<Vec<Value>>,
}

impl MultiplexedConnection {
    fn read(stream: &Stream, offset: usize, count: usize) -> Vec<Value> {
        let mut unread = stream.take();
        for _ in 0..offset {
            unread.pop_front().expect("missing skipped answer");
        }
        let values = unread.drain(..count).collect();
        stream.set(unread);
        values
    }

    async fn record(&mut self, call: Call) {
        poll_fn(|_| {
            if self.pause.take() {
                Poll::Pending
            } else {
                Poll::Ready(())
            }
        })
        .await;
        assert!(self.accepted.replace(Some((CLOCK.get(), call))).is_none());
    }

    async fn send_packed_command(&mut self, cmd: &Cmd) -> RedisResult<Value> {
        self.record(Call::Single(cmd.0)).await;
        match &self.stream {
            Some(stream) => Ok(Self::read(stream, 0, 1)[0]),
            None => Ok(Value::Tag(cmd.0)),
        }
    }

    async fn send_packed_commands(
        &mut self,
        pipeline: &Pipeline,
        offset: usize,
        count: usize,
    ) -> RedisResult<Vec<Value>> {
        let tags: Vec<_> = pipeline.cmds.iter().map(|cmd| cmd.0).collect();
        self.record(if pipeline.atomic {
            Call::Atomic(tags.clone(), offset, count)
        } else {
            Call::Group(tags.clone(), offset, count)
        })
        .await;
        if let Some(values) = self.malformed.take() {
            return Ok(values);
        }
        if let Some(stream) = &self.stream {
            return Ok(Self::read(stream, offset, count));
        }
        assert!(!pipeline.atomic, "transaction requires scripted replies");
        Ok(tags[offset..offset + count]
            .iter()
            .copied()
            .map(Value::Tag)
            .collect())
    }
}
