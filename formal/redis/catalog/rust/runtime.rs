// Single-threaded fixtures for the deterministic tests. One queue slot,
// explicit polls, no scheduling or I/O.
thread_local! {
    static CLOCK: Cell<u8> = const { Cell::new(1) };
    static ADVANCE: Cell<bool> = const { Cell::new(false) };
}

#[derive(Default)]
struct Mailbox {
    blocked: bool,
    slot: Rc<Cell<Option<Waiting>>>,
}
impl Mailbox {
    async fn reserve(&self) -> Result<&Self, ()> {
        if self.blocked {
            std::future::pending().await
        } else {
            Ok(self)
        }
    }
    fn send(&self, w: Waiting) {
        assert!(self.slot.replace(Some(w)).is_none());
    }
}

// The reservation never returns Err. A fixture reaching the silence path
// would be invalid.
struct Silence;
impl Silence {
    fn borrow(&self) -> &Option<Instant> {
        unreachable!("closed mailbox")
    }
}
impl Instant {
    fn elapsed(&self) -> u8 {
        unreachable!("silence check")
    }
}
const HANDOVER: u8 = 0;
const REDIS_OPERATION_TIMEOUT: u8 = 1;

#[derive(Debug, PartialEq, Eq)]
enum Call {
    Single(u8),
    Group(Vec<u8>, usize, usize),
}

#[derive(Clone, Default)]
struct MultiplexedConnection {
    // Clones share one recorder. The tick marks actual acceptance
    // by this synthetic sink, distinct from dispatch or the first poll.
    accepted: Rc<Cell<Option<(u8, Call)>>>,
    pause: Rc<Cell<bool>>,
}

impl MultiplexedConnection {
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
        Ok(cmd.0)
    }

    async fn send_packed_commands(
        &mut self,
        pipeline: &Pipeline,
        offset: usize,
        count: usize,
    ) -> RedisResult<Vec<Value>> {
        let tags: Vec<_> = pipeline.cmds.iter().map(|cmd| cmd.0).collect();
        let range = tags[offset..offset + count].to_vec();
        self.record(Call::Group(tags, offset, count)).await;
        Ok(range)
    }
}
