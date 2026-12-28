use std::{
    cell::Cell,
    future::{Future, poll_fn},
    pin::Pin,
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
    },
    task::{Context, Poll, Waker},
};

#[derive(Clone, Debug, PartialEq, Eq)]
enum RedisError {
    Timeout,
    Closed,
}

type Value = u8;
type RedisResult<T> = Result<T, RedisError>;
fn redis_timeout() -> RedisError {
    RedisError::Timeout
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Instant(u8);

impl Instant {
    fn now() -> Self {
        #[cfg(kani)]
        let tick = 1;
        #[cfg(test)]
        let tick = {
            let sample = CLOCK.get();
            if ADVANCE.take() {
                CLOCK.set(sample + 1);
            }
            sample
        };
        Self(tick)
    }
}

mod redis {
    pub struct Bytes(pub usize);
    impl Bytes {
        pub fn len(self) -> usize {
            self.0
        }
    }
    pub enum Arg {
        Simple(Bytes),
        #[allow(dead_code)]
        Other,
    }
}

#[derive(Clone)]
struct Cmd(u8, usize);
impl Cmd {
    fn args_iter(&self) -> impl Iterator<Item = redis::Arg> {
        std::iter::once(redis::Arg::Simple(redis::Bytes(self.1)))
    }
}

#[cfg(test)]
struct Pipeline {
    cmds: Vec<Cmd>,
}

mod mpsc {
    #[cfg(test)]
    pub struct Receiver<T>(pub std::vec::IntoIter<T>);
    #[cfg(kani)]
    pub struct Receiver<T>(pub Option<T>, pub Option<T>);
    impl<T> Receiver<T> {
        pub fn try_recv(&mut self) -> Result<T, ()> {
            #[cfg(test)]
            let next = self.0.next();
            #[cfg(kani)]
            let next = self.0.take().or_else(|| self.1.take());
            next.ok_or(())
        }
        pub async fn recv(&mut self) -> Option<T> {
            self.try_recv().ok()
        }
    }
}

mod oneshot {
    use super::*;
    #[cfg(test)]
    pub fn channel<T>() -> (Sender<T>, impl Future<Output = Result<T, ()>>) {
        let slot = Rc::new(Cell::new(None));
        let sender = Sender {
            closed: false,
            paired: true,
            slot: Some(Rc::clone(&slot)),
        };
        let answer = poll_fn(move |_| match slot.take() {
            Some(result) => Poll::Ready(Ok(result)),
            None if Rc::strong_count(&slot) == 1 => Poll::Ready(Err(())),
            None => Poll::Pending,
        });
        (sender, answer)
    }

    pub struct Sender<T> {
        pub closed: bool,
        #[cfg(test)]
        pub paired: bool,
        pub slot: Option<Rc<Cell<Option<T>>>>,
    }
    impl<T> Sender<T> {
        // Materialize a result cell only for checks that read it.
        pub fn observe(&mut self) -> Rc<Cell<Option<T>>> {
            Rc::clone(self.slot.get_or_insert_with(Rc::default))
        }
        pub fn is_closed(&self) -> bool {
            #[cfg(kani)]
            let dropped = false;
            #[cfg(test)]
            let dropped = self.paired && Rc::strong_count(self.slot.as_ref().unwrap()) == 1;
            self.closed || dropped
        }
        pub fn send(self, result: T) -> Result<(), T> {
            if self.is_closed() {
                Err(result)
            } else {
                if let Some(slot) = self.slot {
                    assert!(slot.replace(Some(result)).is_none());
                }
                Ok(())
            }
        }
    }
}

struct BatchedConnection {
    carrier: Carrier,
    deadline: Option<Instant>,
}
enum Carrier {
    Batches(Batches),
    #[allow(dead_code)]
    Transport(Never),
}
enum Never {}
impl Never {
    fn may_have_run(&self) -> bool {
        match *self {}
    }
    fn forget(&self) {
        match *self {}
    }
}
struct Batches {
    #[cfg(test)]
    commands: Mailbox,
    #[cfg(test)]
    silent: Silence,
    ticket: Arc<Ticket>,
}

fn connection(ticket: &Arc<Ticket>) -> BatchedConnection {
    BatchedConnection {
        carrier: Carrier::Batches(Batches {
            #[cfg(test)]
            commands: Mailbox::default(),
            #[cfg(test)]
            silent: Silence,
            ticket: Arc::clone(ticket),
        }),
        deadline: None,
    }
}

fn waiting(work: Work) -> Waiting {
    Waiting {
        work,
        deadline: None,
        ticket: Arc::default(),
        reply: oneshot::Sender {
            closed: false,
            #[cfg(test)]
            paired: false,
            slot: None,
        },
    }
}

fn one(id: u8) -> Waiting {
    waiting(Work::One(Cmd(id, 0)))
}

#[cfg(test)]
fn queue(items: Vec<Waiting>) -> mpsc::Receiver<Waiting> {
    mpsc::Receiver(items.into_iter())
}

#[cfg(test)]
fn pipeline(offset: usize, count: usize) -> Waiting {
    waiting(Work::Pipeline {
        pipeline: Pipeline::with_capacity(0),
        offset,
        count,
    })
}

fn tag(w: &Waiting) -> u8 {
    match &w.work {
        Work::One(command) => command.0,
        Work::Pipeline { .. } => 0,
    }
}

fn ready<F: Future>(future: F) -> F::Output {
    let mut future = std::pin::pin!(future);
    match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("fixture expected an immediately ready future"),
    }
}

fn closed() -> RedisError {
    RedisError::Closed
}
fn lane_lost(error: &RedisError) -> bool {
    *error == RedisError::Closed
}

mod tokio {
    pub mod task {
        pub fn unconstrained<F>(future: F) -> F {
            future
        }
    }
}

#[cfg(test)]
impl Pipeline {
    fn with_capacity(n: usize) -> Self {
        Self {
            cmds: Vec::with_capacity(n),
        }
    }
    fn add_command(&mut self, cmd: Cmd) {
        self.cmds.push(cmd);
    }
    fn len(&self) -> usize {
        self.cmds.len()
    }
}

// Opaque for an incoming pipeline. Record up to two tags when the wrapper
// builds a new one. Exceeding the proof fixture's capacity fails the check.
#[cfg(kani)]
struct Pipeline {
    cmds: [u8; 2],
    len: usize,
}
#[cfg(kani)]
impl Pipeline {
    fn with_capacity(n: usize) -> Self {
        assert!(n <= 2);
        Self {
            cmds: [0, 0],
            len: 0,
        }
    }
    fn add_command(&mut self, cmd: Cmd) {
        self.cmds[self.len] = cmd.0;
        self.len += 1;
    }
    fn len(&self) -> usize {
        self.len
    }
}

// Expect either the given pipeline offset, or two coalesced singles at
// offset zero. The two returned tags stand for the entire successful result.
#[cfg(kani)]
struct MultiplexedConnection(Option<usize>, u8, u8);

#[cfg(kani)]
impl MultiplexedConnection {
    async fn send_packed_command(&mut self, _: &Cmd) -> RedisResult<Value> {
        panic!("unexpected singleton")
    }

    async fn send_packed_commands(
        &mut self,
        pipeline: &Pipeline,
        offset: usize,
        count: usize,
    ) -> RedisResult<Vec<Value>> {
        assert!(
            offset == self.0.unwrap_or(0) && count == 2,
            "changed pipeline range"
        );
        if self.0.is_none() {
            assert!(pipeline.len() == 2);
            assert!(
                pipeline.cmds[0] == self.1 && pipeline.cmds[1] == self.2,
                "changed FIFO order"
            );
        }
        Ok(vec![self.1, self.2])
    }
}
