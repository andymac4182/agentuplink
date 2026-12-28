// Read one complete four-byte frame of a detached pipeline. The caller
// has already left. Only the last owed frame can expose the next owner.
use super::{Deadlines, Group, Instant, Producer, Request, Slot, Target, wire};
use std::collections::VecDeque;
use std::task::{Context, Poll, Waker};

#[derive(PartialEq)]
enum Error {
    OutcomeUnknown,
}
#[derive(Clone, Copy)]
struct Frame;
impl Frame {
    fn into_owned(self) -> u8 {
        panic!("detached frame retained")
    }
}

// A status reply never qualifies for the equal-bulk optimization.
impl wire::ArrayLayout {
    fn observe(&mut self, _: usize, _: Frame, _: usize) -> bool {
        false
    }
    fn following(&self, _: &[u8]) -> std::iter::Empty<()> {
        panic!("unexpected bulk fast path")
    }
}
impl Producer {
    fn single(self, _: Frame, _: bool) {
        panic!("early single delivery")
    }
    fn pipeline(self, _: Vec<u8>) {
        panic!("delivery to detached owner")
    }
    fn pipeline_view(self, _: wire::ArrayLayout) {
        panic!("delivery to detached owner")
    }
}

struct Decoder;
impl Decoder {
    fn decode_ref(&mut self, prefix: &[u8]) -> Result<Option<(Frame, usize)>, Error> {
        Ok((prefix.len() >= 4).then_some((Frame, 4)))
    }
}

struct Input {
    bytes: &'static [u8],
    decoder: Decoder,
}
impl Input {
    fn consume(&mut self, count: usize) {
        self.bytes = &self.bytes[count..];
    }
    fn prepare_burst(&mut self, _: usize, _: usize) {
        panic!("already buffered")
    }
    fn poll_read(&mut self, _: &mut Context<'_>, _: &mut (), _: usize) -> Poll<Result<(), Error>> {
        panic!("already buffered")
    }
}

struct Window;
impl Window {
    fn conservative(&mut self) {
        panic!("small frames")
    }
    fn drained(&mut self, _: usize, _: Instant, _: impl FnOnce() -> bool) {
        panic!("second reply is still in the batch")
    }
}

struct Limits {
    frame: usize,
}
struct Config {
    limits: Limits,
    watchdog: u8,
}
struct Driver {
    active: Deadlines<Slot>,
    waiting: Deadlines<Request>,
    replies: VecDeque<usize>,
    input: Input,
    config: Config,
    stream: Box<()>,
    window: Window,
    resume_decode: bool,
    deadline: Option<Instant>,
    batches: usize,
}
impl Driver {
    fn watch_idle(&mut self, _: &mut Context<'_>) -> Result<(), Error> {
        panic!("replies outstanding")
    }
}
include!(concat!(env!("TWIN_TRANSITIONS"), "/proof-read.rs"));

pub(super) fn debt() {
    let (count, budget): (usize, usize) = kani::any();
    kani::assume((1..=1024).contains(&count) && budget <= u32::MAX as usize);
    let mut active = Deadlines::new();
    let id = active.push(
        1,
        Slot {
            target: Target::Pipeline {
                reply: None,
                values: Group::Owned(Vec::new()),
                count,
                bytes_left: budget,
            },
            end_of_batch: false,
        },
    );
    active.disarm(id);
    let next = active.push(
        4,
        Slot {
            target: Target::One(Some(Producer::new(false)), false),
            end_of_batch: true,
        },
    );
    let mut driver = Driver {
        active,
        waiting: Deadlines::new(),
        replies: VecDeque::from([id, next]),
        input: Input {
            bytes: b"+A\r\n+C\r\n",
            decoder: Decoder,
        },
        config: Config {
            limits: Limits { frame: 16 },
            watchdog: 5,
        },
        stream: Box::new(()),
        window: Window,
        resume_decode: true,
        deadline: Some(6),
        batches: 1,
    };
    let mut frames = 1;
    let mut bytes = 16;
    let result = driver.read(
        &mut Context::from_waker(Waker::noop()),
        &mut frames,
        &mut bytes,
        || 2,
    );
    assert!(driver.active.next() == Some(4));
    assert!(matches!(
        driver.active.get(next).target,
        Target::One(Some(_), false)
    ));
    assert!(driver.batches == 1);
    let complete = budget >= 4;
    assert!((result == Err(Error::OutcomeUnknown)) != complete);
    let last = complete && count == 1;
    assert!(
        (driver.active.vacant() == id) == last,
        "premature reply index reuse"
    );
    assert!(driver.replies.len() == 2 - usize::from(last));
    assert!(driver.replies.back() == Some(&next));
    assert!(driver.replies.front() == Some(if last { &next } else { &id }));
    assert!(driver.active.present(id).is_none() == last);
    if !last {
        let Target::Pipeline {
            count: left,
            bytes_left,
            reply,
            ..
        } = &driver.active.get(id).target
        else {
            panic!("missing group")
        };
        assert!(reply.is_none());
        assert!(*left == count - usize::from(complete));
        assert!(*bytes_left == budget - if complete { 4 } else { 0 });
    }
    if complete {
        assert!(result == Ok(true));
        assert!(
            driver.resume_decode && driver.input.bytes.len() == 4 && driver.input.bytes[1] == b'C'
        );
        assert!(frames == 0 && bytes == 12 && driver.deadline == Some(7));
    } else {
        assert!(driver.input.bytes.len() == 8 && frames == 1 && bytes == 16);
    }
    kani::cover!(last && budget == 4, "release at exact byte limit");
    kani::cover!(
        count == 1024 && budget >= 4096,
        "retain the remaining pipeline"
    );
    kani::cover!(
        count == 1 && budget == 3,
        "short budget cannot use next owner's credit"
    );
}
