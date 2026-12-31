//! One task owns both directions. A pending write or flush must never prevent
//! reads of earlier replies. A pending read must not prevent the next batch.
use crate::{
    Config, Error,
    capacity::Capacity,
    deadlines::Deadlines,
    handoff::{Cache, Producer},
    lane::{Group, Request, Target},
    session::{Input, Socket, clear_output},
    window::Window,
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
    time::{Instant, Sleep, sleep_until},
};

struct Slot {
    target: Target,
    end_of_batch: bool,
}

struct Driver {
    rx: crate::publication::Receiver<Producer>,
    stream: Box<dyn Socket>,
    config: Config,
    input: Input,
    output: Vec<u8>,
    written: usize,
    waiting: Deadlines<Request>,
    active: Deadlines<Slot>,
    replies: VecDeque<usize>,
    batches: usize,
    window: Window,
    closed: bool,
    deadline: Option<Instant>,
    armed: bool,
    resume_decode: bool,
    cancel_word: usize,
}

// Constructed before spawning the driver. Runtime shutdown can drop the
// future before its first poll or while callers on another runtime are
// queued behind retained replies. Dropping the receiver alone cannot wake
// callers still waiting for count, byte or response credits.
pub(crate) struct AdmissionGuard {
    pub capacity: Arc<Capacity>,
    pub cache: Arc<Cache>,
}

impl Drop for AdmissionGuard {
    fn drop(&mut self) {
        self.capacity.close();
        self.cache.close();
    }
}

// Build the state before constructing the future. Otherwise the suspended
// task reserves storage both for its original arguments and the live driver.
pub(crate) fn run(
    stream: Box<dyn Socket>,
    input: Input,
    config: Config,
    rx: crate::publication::Receiver<Producer>,
    admission: AdmissionGuard,
) -> impl Future<Output = ()> {
    let mut driver = Driver {
        rx,
        stream,
        config,
        input,
        output: Vec::new(),
        written: 0,
        waiting: Deadlines::new(),
        active: Deadlines::new(),
        replies: VecDeque::new(),
        batches: 0,
        window: Window::new(config.max_batches),
        closed: false,
        deadline: None,
        armed: false,
        resume_decode: false,
        cancel_word: 0,
    };
    async move {
        let mut timer = pin!(sleep_until(Instant::now()));
        let _ = poll_fn(|cx| driver.drive(cx, &admission.cache, timer.as_mut())).await;
        driver.rx.get_mut().close();
        drop(admission);
        // Release staged replies and the socket before draining outstanding
        // senders. The receiver retains its original shutdown protocol.
        let mut rx = driver.into_receiver();
        while let Some(request) = rx.get_mut().recv().await {
            drop(request);
        }
    }
}

impl Driver {
    fn into_receiver(self) -> crate::publication::Receiver<Producer> {
        self.rx
    }

    fn drive(
        &mut self,
        cx: &mut Context<'_>,
        cache: &Cache,
        mut timer: Pin<&mut Sleep>,
    ) -> Poll<Result<(), Error>> {
        // Socket polls alone don't bound work when one read holds a whole
        // pipeline, or a long queue of deadlines fires together.
        let mut cancellations = crate::cancel::POLL_BUDGET;
        let mut expirations = 256;
        let mut frames = 128;
        let mut bytes = 256 * 1024;
        // Only reuse a Pending registration within this call. Next poll
        // may carry a different waker or be the promised publication wake.
        let mut inbox_armed = false;
        for _ in 0..64 {
            self.cancel_word =
                cache
                    .cancellations
                    .drain(self.cancel_word, &mut cancellations, |id, sent| {
                        self.withdraw(id, sent)
                    });
            let now = Instant::now();
            self.expire(now, &mut expirations);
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
                self.window = Window::new(self.config.max_batches);
                if self.waiting.front().is_none() {
                    self.waiting = Deadlines::new();
                }
                cache.trim();
            }
            let mut progress = self.read(cx, &mut frames, &mut bytes, Instant::now)?;
            if expirations == 0 || frames == 0 || bytes == 0 {
                // A timeout wave still owes the socket one bounded read, and
                // a full read turn must let a previously staged write advance.
                // Do not start another batch until the next turn.
                if !self.output.is_empty() {
                    self.write(cx)?;
                }
                break;
            }
            if progress && self.replies.is_empty() {
                // The read consumed the last physical reply. Check the idle
                // boundary before a queued command can inherit a stray byte
                // from the next read. Pending also arms EOF, so no extra
                // driver pass is needed just to watch the idle socket.
                self.watch_idle(cx)?;
                progress = false;
            }
            // A short batch typically drains the channel before a successful
            // flush. Avoid registering the very same waker a second time.
            // The empty check is a hint only. Pending guarantees a wake even
            // when publication races the check or Tokio yielded cooperatively.
            if !inbox_armed || !self.rx.get_mut().is_empty() || self.rx.get_mut().is_closed() {
                inbox_armed = false;
                if self.output.is_empty() && self.batches < self.window.limit() {
                    // Pending from an exhausted socket poll does not mean
                    // the wire was quiet. A parked call can bypass Tokio's
                    // channel budget. Retry the read before committing one,
                    // even when older replies are still waiting on the wire.
                    if self.waiting.front().is_some() && !tokio::task::coop::has_budget_remaining()
                    {
                        break;
                    }
                    progress |= self.gather(cx, &mut inbox_armed);
                } else if !self.closed {
                    // Incoming deadlines must stay visible even while all
                    // dispatch slots are occupied or a write is backpressured.
                    progress |= self.park(cx);
                }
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
            // Let the socket and timers make progress even during a cancellation
            // burst. A paused scan has to resume without relying on a new mark.
            if cancellations == 0 {
                break;
            }
            if !progress {
                // No indexed owner can be withdrawn after the last reply.
                // A new publication wakes the inbox, and its commit still
                // checks for cancellation before taking a wire position.
                let idle = self.replies.is_empty() && self.waiting.front().is_none();
                let wake = if idle {
                    self.deadline
                } else {
                    [self.deadline, self.waiting.next(), self.active.next()]
                        .into_iter()
                        .flatten()
                        .min()
                };
                if let Some(until) = wake {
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
                if !idle && cache.cancellations.arm(cx) {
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
        // Spend the shared budget in deadline order. An earlier active
        // deadline must not sit behind a whole queue of later timeouts.
        while *left != 0 {
            let queued = self.waiting.due(now);
            let cutoff = queued.map_or(now, |id| self.waiting.at(id));
            if let Some(id) = self.active.due(cutoff) {
                self.active.disarm(id);
                self.active.get_mut(id).target.expire();
            } else if let Some(id) = queued {
                drop(self.waiting.remove(id));
            } else {
                break;
            }
            *left -= 1;
        }
    }

    fn incoming(&mut self, cx: &mut Context<'_>) -> Option<Request> {
        if self.closed {
            return None;
        }
        match self.rx.get_mut().poll_recv(cx) {
            Poll::Ready(Some(request)) => Some(Request::from_message(request)),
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
    fn gather(&mut self, cx: &mut Context<'_>, inbox_armed: &mut bool) -> bool {
        let was_idle = self.replies.is_empty();
        let mut released = None;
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
                    // We only consult the inbox once the parked FIFO is empty.
                    *inbox_armed = !self.closed;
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
                    target: request.stage(&mut self.output, self.config.reply_bytes, &mut released),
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
        use crate::fixture_codec::io::{WriteStep, poll_write_frame};
        let before = self.written;
        match poll_write_frame(&mut *self.stream, cx, &self.output, &mut self.written) {
            // The last write may have completed just before a blocked flush.
            Poll::Pending => Ok(self.written != before),
            Poll::Ready(Err(_)) => Err(Error::OutcomeUnknown),
            Poll::Ready(Ok(WriteStep::Advanced)) => Ok(true),
            Poll::Ready(Ok(WriteStep::Flushed)) => {
                self.window
                    .flushed(self.batches, self.output.len() > self.config.batch_bytes);
                self.written = 0;
                clear_output(&mut self.output);
                Ok(true)
            }
        }
    }

    fn watch_idle(&mut self, cx: &mut Context<'_>) -> Result<(), Error> {
        // Watch idle EOF without allocating a buffer. Any unsolicited
        // byte would make the next response association ambiguous.
        match Pin::new(&mut *self.stream).poll_read(cx, &mut ReadBuf::new(&mut [0])) {
            Poll::Ready(_) => Err(Error::OutcomeUnknown),
            Poll::Pending => Ok(()),
        }
    }

    fn read(
        &mut self,
        cx: &mut Context<'_>,
        frames: &mut usize,
        bytes: &mut usize,
        mut clock: impl FnMut() -> Instant,
    ) -> Result<bool, Error> {
        if self.replies.is_empty() {
            self.watch_idle(cx)?;
            return Ok(false);
        }
        if !std::mem::take(&mut self.resume_decode) {
            let id = *self.replies.front().expect("pending reply");
            let (budget, pending) = match &self.active.get(id).target {
                Target::Pipeline {
                    bytes_left, count, ..
                } => (*bytes_left, *count),
                Target::One(..) => (self.config.limits.frame, self.replies.len()),
            };
            self.input.prepare_burst(pending, budget);
            match self.input.poll_read(cx, &mut *self.stream, budget) {
                Poll::Pending => return Ok(false),
                Poll::Ready(result) => result?,
            }
        }

        let mut tail = &self.input.bytes[..];
        while !tail.is_empty() {
            let id = *self.replies.front().ok_or(Error::OutcomeUnknown)?;
            let until = self.active.at(id);
            let slot = self.active.get_mut(id);
            let budget = match &slot.target {
                Target::Pipeline { bytes_left, .. } => *bytes_left,
                Target::One(..) => self.config.limits.frame,
            };
            // A previous socket read may also contain bytes for a different
            // request. Only count this frame's bytes against the pipeline.
            let prefix = &tail[..tail.len().min(budget)];
            let Some((frame, used)) = self.input.decoder.decode_ref(prefix)? else {
                if prefix.len() >= budget {
                    return Err(Error::OutcomeUnknown);
                }
                break;
            };
            // The watchdog covers consecutive completions even if both
            // frames came from the same read. A partial frame cannot reset it.
            let mut now = clock();
            if self.deadline.is_some_and(|end| now >= end) {
                return Err(Error::OutcomeUnknown);
            }
            self.deadline = Some(now + self.config.watchdog);
            // A retained pipeline has one owner, byte cap and caller deadline.
            // Consume a contiguous run of equal bulk replies in one copy, but
            // each complete frame still advances the watchdog separately.
            let mut completed = 1;
            if now < until
                && let Target::Pipeline {
                    values: Group::View(layout),
                    count,
                    ..
                } = &mut slot.target
                && layout.observe(*count, frame, used)
                && *count > 1
                && *frames > 1
                && *bytes > used
            {
                let limit = (*count).min(*frames).min((*bytes).div_ceil(used));
                for _ in layout.following(prefix).take(limit - 1) {
                    now = clock();
                    if self.deadline.is_some_and(|end| now >= end) {
                        return Err(Error::OutcomeUnknown);
                    }
                    self.deadline = Some(now + self.config.watchdog);
                    completed += 1;
                    if now >= until {
                        break;
                    }
                }
            }
            if now >= until {
                slot.target.expire();
            }
            // The run only advances over whole cells in the budgeted prefix.
            let consumed = completed * used;
            let finished = match &mut slot.target {
                Target::One(..) => true,
                Target::Pipeline {
                    reply,
                    values,
                    count,
                    bytes_left,
                } => {
                    *bytes_left = bytes_left
                        .checked_sub(consumed)
                        .ok_or(Error::OutcomeUnknown)?;
                    if let Some(producer) = reply.as_mut().filter(|p| !p.is_closed()) {
                        match values {
                            Group::Owned(values) => {
                                if values.is_empty() {
                                    values.reserve_exact(*count);
                                }
                                values.push(frame.into_owned());
                            }
                            Group::View(_) => {
                                producer.buffer.extend_from_slice(&prefix[..consumed])
                            }
                        }
                    }
                    *count -= completed;
                    *count == 0
                }
            };
            // Avoid extra depth for large values that a caller may retain.
            if used > 64 * 1024 {
                self.window.conservative();
            }
            if finished {
                self.replies.pop_front();
                let slot = self.active.remove(id);
                if slot.end_of_batch {
                    let waiting = &self.waiting;
                    self.window.drained(self.batches, now, || {
                        waiting.front().is_some_and(|id| {
                            waiting.at(id) > now && !waiting.get(id).reply.is_closed()
                        })
                    });
                    self.batches -= 1;
                }
                match slot.target {
                    Target::One(Some(reply), view) => reply.single(frame, view),
                    Target::Pipeline {
                        reply: Some(reply),
                        values,
                        ..
                    } => match values {
                        Group::Owned(values) => reply.pipeline(values),
                        Group::View(layout) => reply.pipeline_view(layout),
                    },
                    _ => {}
                }
            }
            tail = &tail[consumed..];
            *frames -= completed;
            *bytes = bytes.saturating_sub(consumed);
            if *frames == 0 || *bytes == 0 {
                // The next poll must decode any coalesced suffix first,
                // even if no subsequent socket read will ever complete.
                self.resume_decode = !tail.is_empty();
                if self.resume_decode && self.replies.is_empty() {
                    return Err(Error::OutcomeUnknown);
                }
                break;
            }
        }
        // The decoder's offsets for an incomplete frame are relative to
        // tail. Leave that prefix intact and advance the backing store once.
        let consumed = self.input.bytes.len() - tail.len();
        if consumed != 0 {
            self.input.consume(consumed);
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::task::Waker;

    #[tokio::test(start_paused = true)]
    async fn coalesced_replies_each_observe_the_inter_reply_watchdog() {
        let config = Config::default();
        let start = Instant::now();
        let first = start + config.watchdog / 2;
        let cutoff = first + config.watchdog;
        // A second frame at the original deadline is on time after the first
        // completion. One exactly at the renewed deadline is too late.
        for second in [start + config.watchdog, cutoff] {
            let (_tx, rx) = crate::publication::channel();
            let mut input = Input::new(config.limits);
            input.bytes.extend_from_slice(b":1\r\n:2\r\n");
            let mut driver = Driver {
                rx,
                stream: Box::new(tokio::io::duplex(64).0),
                config,
                input,
                output: Vec::new(),
                written: 0,
                waiting: Deadlines::new(),
                active: Deadlines::new(),
                replies: VecDeque::new(),
                batches: 1,
                window: Window::new(config.max_batches),
                closed: false,
                deadline: Some(start + config.watchdog),
                armed: false,
                resume_decode: true,
                cancel_word: 0,
            };
            for end_of_batch in [false, true] {
                let id = driver.active.push(
                    cutoff + config.watchdog,
                    Slot {
                        target: Target::One(None, false),
                        end_of_batch,
                    },
                );
                driver.replies.push_back(id);
            }
            let mut cx = Context::from_waker(Waker::noop());
            let mut frames = 128;
            let mut bytes = 256 * 1024;
            let mut times = [first, second].into_iter();
            let result = driver.read(&mut cx, &mut frames, &mut bytes, || times.next().unwrap());
            if second == cutoff {
                assert_eq!(result, Err(Error::OutcomeUnknown));
                assert_eq!(driver.replies.len(), 1);
                assert_eq!(driver.deadline, Some(cutoff));
            } else {
                assert_eq!(result, Ok(true));
                assert!(driver.replies.is_empty());
                assert_eq!(driver.deadline, Some(second + config.watchdog));
            }
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Stop {
        Next,
        Frames,
        Bytes,
        Watchdog,
        Caller,
        Invalid,
        Cap,
    }

    #[tokio::test(start_paused = true)]
    async fn equal_bulk_runs_respect_each_deadline_and_the_next_reply() {
        use crate::{
            handoff::Output,
            wire::{ArrayLayout, Frame},
        };
        use std::time::Duration;
        for stop in [
            Stop::Next,
            Stop::Frames,
            Stop::Bytes,
            Stop::Watchdog,
            Stop::Caller,
            Stop::Invalid,
            Stop::Cap,
        ] {
            let config = Config::default();
            let start = Instant::now();
            let tick = Duration::from_millis(1);
            let end = start + config.timeout;
            let (_tx, rx) = crate::publication::channel();
            let mut input = Input::new(config.limits);
            input
                .bytes
                .extend_from_slice(b"$1\r\na\r\n$1\r\nb\r\n$1\r\nc\r\n$1\r\nd\r\n");
            if stop == Stop::Invalid {
                input.bytes[19] = b'!';
            }
            let mut driver = Driver {
                rx,
                stream: Box::new(tokio::io::duplex(64).0),
                config,
                input,
                output: Vec::new(),
                written: 0,
                waiting: Deadlines::new(),
                active: Deadlines::new(),
                replies: VecDeque::new(),
                batches: 1,
                window: Window::new(config.max_batches),
                closed: false,
                deadline: Some(start + config.watchdog),
                armed: false,
                resume_decode: true,
                cancel_word: 0,
            };
            let cache = Cache::new(2);
            let (mut group, first) = cache.checkout(cache.reserve(end).await.unwrap(), 8);
            let (mut next, last) = cache.checkout(cache.reserve(end).await.unwrap(), 8);
            let until = if stop == Stop::Caller {
                start + tick * 2
            } else {
                end
            };
            assert!(first.commit_at(None, driver.active.vacant()));
            let id = driver.active.push(
                until,
                Slot {
                    target: Target::Pipeline {
                        reply: Some(first),
                        values: Group::View(ArrayLayout::pipeline(3)),
                        count: 3,
                        bytes_left: if stop == Stop::Cap { 20 } else { 28 },
                    },
                    end_of_batch: false,
                },
            );
            driver.replies.push_back(id);
            assert!(last.commit_at(None, driver.active.vacant()));
            let neighbor = driver.active.push(
                end,
                Slot {
                    target: Target::One(Some(last), true),
                    end_of_batch: true,
                },
            );
            driver.replies.push_back(neighbor);
            let mut cx = Context::from_waker(Waker::noop());
            let mut samples = 0;
            let mut clock = || {
                samples += 1;
                if stop == Stop::Watchdog && samples == 2 {
                    start + tick + config.watchdog
                } else {
                    start + tick * samples
                }
            };
            let mut frames = if stop == Stop::Frames { 2 } else { 128 };
            let mut bytes = if stop == Stop::Bytes { 8 } else { 256 * 1024 };
            let result = driver.read(&mut cx, &mut frames, &mut bytes, &mut clock);
            if matches!(stop, Stop::Invalid | Stop::Watchdog | Stop::Cap) {
                assert_eq!(result, Err(Error::OutcomeUnknown), "{stop:?}");
                assert_eq!(samples, 2);
                drop(driver);
                assert!(matches!(group.receive().await, Err(Error::OutcomeUnknown)));
                assert!(matches!(next.receive().await, Err(Error::OutcomeUnknown)));
                continue;
            }
            assert_eq!(result, Ok(true));
            if matches!(stop, Stop::Frames | Stop::Bytes) {
                assert!(driver.resume_decode);
                assert!(matches!(
                    driver.active.get(id).target,
                    Target::Pipeline {
                        count: 1,
                        bytes_left: 14,
                        ..
                    }
                ));
                assert_eq!(
                    driver.read(&mut cx, &mut 128, &mut 1024, &mut clock),
                    Ok(true)
                );
            }
            assert_eq!(samples, 4);
            assert!(driver.replies.is_empty());
            if stop == Stop::Caller {
                assert!(matches!(group.receive().await, Err(Error::OutcomeUnknown)));
            } else {
                let Ok(Output::View(layout)) = group.receive().await else {
                    panic!("{stop:?}")
                };
                let answer = group.response(layout);
                let Frame::Array(mut values) = answer.view() else {
                    panic!("group")
                };
                for expected in [b"a", b"b", b"c"] {
                    assert_eq!(values.next(), Some(Frame::Bulk(Some(expected))));
                }
                assert!(values.next().is_none());
            }
            let Ok(Output::View(layout)) = next.receive().await else {
                panic!("{stop:?}")
            };
            assert_eq!(next.response(layout).view(), Frame::Bulk(Some(b"d")));
        }
    }
}
