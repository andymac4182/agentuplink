//! One task owns both directions. A pending write or flush must never prevent
//! reads of earlier replies. A pending read must not prevent the next batch.
use crate::{
    Config, Error,
    capacity::Capacity,
    deadlines::Deadlines,
    handoff::Cache,
    lane::{Request, Target},
    session::{Input, Socket, clear_output},
};
use std::{
    collections::VecDeque,
    future::poll_fn,
    pin::{Pin, pin},
    sync::Arc,
    task::{Context, Poll},
};
use tokio::{
    io::ReadBuf,
    sync::mpsc,
    time::{Instant, Sleep, sleep_until},
};

struct Slot {
    target: Target,
    end_of_batch: bool,
}

struct Driver<'a> {
    rx: &'a mut mpsc::UnboundedReceiver<Request>,
    stream: Box<dyn Socket>,
    config: Config,
    input: Input,
    output: Vec<u8>,
    written: usize,
    waiting: Deadlines<Request>,
    active: Deadlines<Slot>,
    replies: VecDeque<usize>,
    batches: usize,
    closed: bool,
    deadline: Option<Instant>,
    timer: Pin<&'a mut Sleep>,
    armed: bool,
    resume_decode: bool,
}

pub(crate) async fn run(
    stream: Box<dyn Socket>,
    input: Input,
    config: Config,
    mut rx: mpsc::UnboundedReceiver<Request>,
    capacity: Arc<Capacity>,
    cache: Arc<Cache>,
) {
    // Keep the sole timer inside the owner task. It stays unarmed until
    // there is work to watch or an idle cache to trim.
    let mut timer = pin!(sleep_until(Instant::now()));
    let mut driver = Driver {
        rx: &mut rx,
        stream,
        config,
        input,
        output: Vec::new(),
        written: 0,
        waiting: Deadlines::new(),
        active: Deadlines::new(),
        replies: VecDeque::new(),
        batches: 0,
        closed: false,
        deadline: None,
        timer: timer.as_mut(),
        armed: false,
        resume_decode: false,
    };
    let _ = poll_fn(|cx| driver.drive(cx, &cache)).await;
    // Reject new publications and wake both admission queues. Then retire
    // the connection and drop every unsent reservation already published.
    driver.rx.close();
    capacity.close();
    cache.close();
    drop(driver);
    while let Some(request) = rx.recv().await {
        drop(request);
    }
}

impl Driver<'_> {
    fn drive(&mut self, cx: &mut Context<'_>, cache: &Cache) -> Poll<Result<(), Error>> {
        // Socket polls alone don't bound work when one read holds a whole
        // pipeline, or a long queue of deadlines fires together.
        let mut expirations = 256;
        let mut frames = 128;
        let mut bytes = 256 * 1024;
        for _ in 0..64 {
            cache
                .cancellations
                .drain(|id, sent| self.withdraw(id, sent));
            let now = Instant::now();
            self.expire(now, &mut expirations);
            if expirations == 0 {
                break;
            }
            if self.deadline.is_some_and(|deadline| now >= deadline) {
                if !self.replies.is_empty() || !self.output.is_empty() {
                    return Poll::Ready(Err(Error::OutcomeUnknown));
                }
                // The same timer doubles as a one-shot idle trim. Reclaim
                // buffers only after a full quiet window. Keep watching EOF.
                self.deadline = None;
                self.armed = false;
                self.input = Input::new(self.config.limits);
                self.output = Vec::new();
                self.replies = VecDeque::new();
                self.active = Deadlines::new();
                if self.waiting.front().is_none() {
                    self.waiting = Deadlines::new();
                }
                cache.trim();
            }
            let mut progress = self.read(cx, &mut frames, &mut bytes)?;
            if frames == 0 || bytes == 0 {
                break;
            }
            if self.output.is_empty() && self.batches < self.config.max_batches {
                progress |= self.gather(cx);
            } else if !self.closed {
                // Incoming deadlines must stay visible even while all
                // dispatch slots are occupied or a write is backpressured.
                progress |= self.park(cx);
            }
            if !self.output.is_empty() {
                progress |= self.write(cx)?;
            }
            if self.closed
                && self.waiting.front().is_none()
                && self.replies.is_empty()
                && self.output.is_empty()
            {
                return Poll::Ready(Ok(()));
            }
            if !progress {
                let wake = [self.deadline, self.waiting.next(), self.active.next()]
                    .into_iter()
                    .flatten()
                    .min();
                if let Some(until) = wake {
                    let timer = &mut self.timer;
                    if !self.armed || timer.deadline() > until {
                        timer.as_mut().reset(until);
                        self.armed = true;
                    }
                    // Keep an earlier wake-up as replies arrive. Re-arm only
                    // when it fires, instead of rescheduling for each frame.
                    if timer.as_mut().poll(cx).is_ready() {
                        if Instant::now() >= until {
                            continue;
                        }
                        timer.as_mut().reset(until);
                        if timer.as_mut().poll(cx).is_ready() {
                            continue;
                        }
                    }
                }
                if cache.cancellations.arm(cx) {
                    continue;
                }
                return Poll::Pending;
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn withdraw(&mut self, id: usize, sent: bool) {
        // Hints may race a reply, a deadline or reuse of an index. Only a
        // currently cancelled owner can be retired by an old hint.
        if sent {
            if self
                .active
                .present(id)
                .is_some_and(|slot| slot.target.withdrawn())
            {
                self.active.disarm(id);
                self.active.get_mut(id).target.expire();
            }
        } else if self
            .waiting
            .present(id)
            .is_some_and(|request| request.reply.is_closed())
        {
            drop(self.waiting.remove(id));
        }
    }

    fn expire(&mut self, now: Instant, left: &mut usize) {
        while let Some(id) = self.waiting.due(now) {
            if *left == 0 {
                return;
            }
            *left -= 1;
            drop(self.waiting.remove(id));
        }
        while let Some(id) = self.active.due(now) {
            if *left == 0 {
                return;
            }
            *left -= 1;
            self.active.disarm(id);
            self.active.get_mut(id).target.expire();
        }
    }

    fn incoming(&mut self, cx: &mut Context<'_>) -> Option<Request> {
        if self.closed {
            return None;
        }
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(request)) => Some(request),
            Poll::Ready(None) => {
                self.closed = true;
                None
            }
            Poll::Pending => None,
        }
    }

    fn enqueue(&mut self, request: Request) {
        let id = self.waiting.vacant();
        if request.reply.park(id) {
            let actual = self.waiting.push(request.deadline, request);
            debug_assert_eq!(actual, id);
        }
    }

    fn park(&mut self, cx: &mut Context<'_>) -> bool {
        let mut changed = false;
        for _ in 0..self.config.batch_commands {
            let Some(request) = self.incoming(cx) else {
                break;
            };
            self.enqueue(request);
            changed = true;
        }
        changed
    }

    // Use the immediately available FIFO prefix. Never wait to form a batch.
    // Receiving directly into the batch keeps the waiting index cold.
    fn gather(&mut self, cx: &mut Context<'_>) -> bool {
        let was_idle = self.replies.is_empty();
        let mut commands = 0;
        let mut attempts = 0;
        while attempts < self.config.batch_commands && self.output.len() < self.config.batch_bytes {
            let slots = self.config.batch_commands - commands;
            let room = self.config.batch_bytes - self.output.len();
            let fits = |request: &Request| {
                commands == 0 || (request.count() <= slots && request.reply.buffer.len() <= room)
            };
            let parked = self.waiting.front();
            let request = if let Some(id) = parked {
                if !fits(self.waiting.get(id)) {
                    break;
                }
                self.waiting.remove(id)
            } else {
                let Some(request) = self.incoming(cx) else {
                    break;
                };
                if !fits(&request) {
                    self.enqueue(request);
                    break;
                }
                request
            };
            attempts += 1;
            let active = self.active.vacant();
            if !request.commit_at(parked, active) {
                continue;
            }
            commands += request.count();
            let id = self.active.push(
                request.deadline,
                Slot {
                    target: request.stage(&mut self.output, self.config.reply_bytes),
                    end_of_batch: false,
                },
            );
            debug_assert_eq!(id, active);
            self.replies.push_back(id);
            if commands == self.config.batch_commands {
                break;
            }
        }
        if commands > 0 {
            let last = *self.replies.back().expect("new batch has a reply");
            self.active.get_mut(last).end_of_batch = true;
            self.batches += 1;
            if was_idle {
                self.deadline = Some(Instant::now() + self.config.watchdog);
            }
        }
        attempts > 0
    }

    fn write(&mut self, cx: &mut Context<'_>) -> Result<bool, Error> {
        let mut stream = Pin::new(&mut *self.stream);
        let mut progress = false;
        if self.written < self.output.len() {
            match stream.as_mut().poll_write(cx, &self.output[self.written..]) {
                Poll::Pending => return Ok(false),
                Poll::Ready(Ok(0) | Err(_)) => return Err(Error::OutcomeUnknown),
                Poll::Ready(Ok(n)) => {
                    progress = true;
                    self.written += n;
                    if self.written < self.output.len() {
                        return Ok(true);
                    }
                }
            }
        }
        match stream.poll_flush(cx) {
            Poll::Pending => Ok(progress),
            Poll::Ready(Err(_)) => Err(Error::OutcomeUnknown),
            Poll::Ready(Ok(())) => {
                self.written = 0;
                clear_output(&mut self.output);
                Ok(true)
            }
        }
    }

    fn read(
        &mut self,
        cx: &mut Context<'_>,
        frames: &mut usize,
        bytes: &mut usize,
    ) -> Result<bool, Error> {
        if self.replies.is_empty() {
            // Observe idle EOF without allocating a read buffer. Any unsolicited
            // byte would make the next response association ambiguous.
            return match Pin::new(&mut *self.stream).poll_read(cx, &mut ReadBuf::new(&mut [0])) {
                Poll::Ready(_) => Err(Error::OutcomeUnknown),
                Poll::Pending => Ok(false),
            };
        }
        if !std::mem::take(&mut self.resume_decode) {
            let id = *self.replies.front().expect("pending reply");
            let budget = match &self.active.get(id).target {
                Target::Pipeline { bytes_left, .. } => *bytes_left,
                Target::One(..) => self.config.limits.frame,
            };
            let read = pin!(self.input.read(&mut *self.stream, budget));
            match read.poll(cx) {
                Poll::Pending => return Ok(false),
                Poll::Ready(result) => result?,
            }
        }

        let mut completed = None;
        while !self.input.bytes.is_empty() {
            let id = *self.replies.front().ok_or(Error::OutcomeUnknown)?;
            let until = self.active.at(id);
            let slot = self.active.get_mut(id);
            let budget = match &slot.target {
                Target::Pipeline { bytes_left, .. } => *bytes_left,
                Target::One(..) => self.config.limits.frame,
            };
            // A previous socket read may also contain bytes for a different
            // request. Only count this frame's bytes against the pipeline.
            let prefix = &self.input.bytes[..self.input.bytes.len().min(budget)];
            let Some((frame, used)) = self.input.decoder.decode_ref(prefix)? else {
                if prefix.len() >= budget {
                    return Err(Error::OutcomeUnknown);
                }
                break;
            };
            let now = Instant::now();
            if self.deadline.is_some_and(|end| now >= end) && completed.is_none() {
                return Err(Error::OutcomeUnknown);
            }
            if now >= until {
                slot.target.expire();
            }
            completed = Some(now);
            let finished = match &mut slot.target {
                Target::One(..) => true,
                Target::Pipeline {
                    reply,
                    values,
                    count,
                    bytes_left,
                } => {
                    *bytes_left = bytes_left.checked_sub(used).ok_or(Error::OutcomeUnknown)?;
                    if reply.as_ref().is_some_and(|producer| !producer.is_closed()) {
                        if values.is_empty() {
                            values.reserve_exact(*count);
                        }
                        values.push(frame.into_owned());
                    }
                    *count -= 1;
                    *count == 0
                }
            };
            if finished {
                self.replies.pop_front();
                let slot = self.active.remove(id);
                if slot.end_of_batch {
                    self.batches -= 1;
                }
                match slot.target {
                    Target::One(Some(reply), view) => reply.single(frame, view),
                    Target::Pipeline {
                        reply: Some(reply),
                        values,
                        ..
                    } => reply.pipeline(values),
                    _ => {}
                }
            }
            self.input.consume(used);
            *frames -= 1;
            *bytes = bytes.saturating_sub(used);
            if *frames == 0 || *bytes == 0 {
                // The next poll must decode any coalesced suffix first,
                // even if no subsequent socket read will ever complete.
                self.resume_decode = !self.input.bytes.is_empty();
                if self.resume_decode && self.replies.is_empty() {
                    return Err(Error::OutcomeUnknown);
                }
                break;
            }
        }
        if let Some(now) = completed {
            self.deadline = Some(now + self.config.watchdog);
        }
        Ok(true)
    }
}
