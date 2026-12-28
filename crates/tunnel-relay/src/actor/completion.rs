use super::*;

/// Where a supervised task (the actor or the maintenance ticker) is in its
/// life.  `Running` is the only phase with a successor: the first outcome
/// recorded is the one kept.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub(super) enum CompletionPhase {
    Running = 0,
    /// The task returned.
    Completed = 1,
    /// The task panicked.
    Failed = 2,
    /// The task was aborted and an abort of it is a failure (the actor).
    Aborted = 3,
    /// The task was aborted and an abort of it is not a failure (the
    /// maintenance ticker, task row M6-C175).
    Stopped = 4,
}

/// What ended a supervised task.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum CompletionEvent {
    /// The task's own future finished; `failed` when it panicked.
    Finished {
        failed: bool,
    },
    Aborted,
    Stopped,
}

/// An outcome offered to a completion that already has one.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct CompletionAlreadyRecorded(pub(super) CompletionPhase);

impl CompletionPhase {
    pub(super) const ALL: [Self; 5] = [
        Self::Running,
        Self::Completed,
        Self::Failed,
        Self::Aborted,
        Self::Stopped,
    ];

    pub(super) fn from_u8(value: u8) -> Self {
        Self::ALL
            .into_iter()
            .find(|phase| *phase as u8 == value)
            .expect("a stored completion phase")
    }

    /// The whole transition table: `Running` takes any outcome, and a
    /// recorded outcome is final.
    pub(super) fn on_event(
        self,
        event: CompletionEvent,
    ) -> Result<Self, CompletionAlreadyRecorded> {
        match (self, event) {
            (Self::Running, CompletionEvent::Finished { failed: false }) => Ok(Self::Completed),
            (Self::Running, CompletionEvent::Finished { failed: true }) => Ok(Self::Failed),
            (Self::Running, CompletionEvent::Aborted) => Ok(Self::Aborted),
            (Self::Running, CompletionEvent::Stopped) => Ok(Self::Stopped),
            (recorded, _) => Err(CompletionAlreadyRecorded(recorded)),
        }
    }

    pub(super) fn is_done(self) -> bool {
        self != Self::Running
    }

    pub(super) fn is_failure(self) -> bool {
        matches!(self, Self::Failed | Self::Aborted)
    }
}

#[derive(Clone)]
pub(super) struct ActorCompletion {
    /// A [`CompletionPhase`] discriminant.  One atomic, so an observer never
    /// sees a failure without completion or the reverse.
    pub(super) phase: Arc<std::sync::atomic::AtomicU8>,
    pub(super) notify: Arc<Notify>,
}

impl Default for ActorCompletion {
    fn default() -> Self {
        Self {
            phase: Arc::new(std::sync::atomic::AtomicU8::new(
                CompletionPhase::Running as u8,
            )),
            notify: Arc::default(),
        }
    }
}

impl ActorCompletion {
    pub(super) fn phase(&self) -> CompletionPhase {
        CompletionPhase::from_u8(self.phase.load(Ordering::Acquire))
    }

    /// The only place the phase changes.  Applies [`CompletionPhase::on_event`]
    /// atomically and wakes the waiters on the one transition out of
    /// `Running`; a later event is refused and changes nothing.
    pub(super) fn transition(
        &self,
        event: CompletionEvent,
    ) -> Result<CompletionPhase, CompletionAlreadyRecorded> {
        let mut current = self.phase();
        loop {
            let next = current.on_event(event)?;
            match self.phase.compare_exchange(
                current as u8,
                next as u8,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    self.notify.notify_waiters();
                    return Ok(next);
                }
                Err(actual) => current = CompletionPhase::from_u8(actual),
            }
        }
    }

    /// Record the task's own outcome.
    pub(super) fn mark_done(&self, failed: bool) {
        let _ = self.transition(CompletionEvent::Finished { failed });
    }

    /// Record an abort that is a failure, unless an outcome was already
    /// recorded.
    pub(super) fn mark_aborted(&self) {
        let _ = self.transition(CompletionEvent::Aborted);
    }

    /// Record an abort that is not a failure (the maintenance ticker), unless
    /// an outcome was already recorded: a recorded panic is kept.
    pub(super) fn mark_stopped(&self) {
        let _ = self.transition(CompletionEvent::Stopped);
    }

    pub(super) fn is_done(&self) -> bool {
        self.phase().is_done()
    }

    pub(super) async fn wait(&self) {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.is_done() {
                return;
            }
            notified.await;
        }
    }

    pub(super) fn failed(&self) -> bool {
        self.phase().is_failure()
    }

    /// Wait for the reply to a command this actor was sent, or for the actor
    /// to end, whichever comes first (task row M6-C162).
    ///
    /// Dropping a tokio mpsc receiver drains its queue, but a `send` that
    /// reserved its slot before the drop and stores its value after the drain
    /// leaves the command -- and the reply sender inside it -- in the channel
    /// until the last sender is dropped. Every relay handle clones that
    /// sender, so an unbounded `receiver.await` would wait forever after an
    /// actor panic or abort. A finished actor answers nothing more; a reply
    /// it sent before it finished is still returned. `None` means no reply.
    ///
    /// Completion is polled first so that a reply already sent by an actor
    /// that has since ended is taken by the `try_recv` arm deterministically
    /// (the actor sends before it records completion).
    pub(super) async fn reply<T>(&self, receiver: &mut oneshot::Receiver<T>) -> Option<T> {
        tokio::select! {
            biased;
            () = self.wait() => receiver.try_recv().ok(),
            reply = &mut *receiver => reply.ok(),
        }
    }
}

/// Records an actor or maintenance task's completion as aborted if its future
/// is dropped before it records an outcome itself, so every abort route --
/// including one that never reaches `abort_actor_task`, or a task aborted
/// before its first poll -- leaves the completion set (task row M6-C162).
/// An aborted actor is a failure; an aborted maintenance ticker is not, and
/// its completion never shows `failed` (task row M6-C175).
pub(super) struct CompletionOnDrop {
    pub(super) completion: ActorCompletion,
    pub(super) abort_is_failure: bool,
}

impl CompletionOnDrop {
    pub(super) fn actor(completion: ActorCompletion) -> Self {
        Self {
            completion,
            abort_is_failure: true,
        }
    }

    pub(super) fn maintenance(completion: ActorCompletion) -> Self {
        Self {
            completion,
            abort_is_failure: false,
        }
    }
}

impl Drop for CompletionOnDrop {
    fn drop(&mut self) {
        if self.abort_is_failure {
            self.completion.mark_aborted();
        } else {
            self.completion.mark_stopped();
        }
    }
}
