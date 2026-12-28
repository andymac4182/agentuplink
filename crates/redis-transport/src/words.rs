//! The words that callers and the connection's task share without a lock.
//!
//! They stand alone, with the atomics of `crate::atomics`, so that `loom/`
//! can build this very file with Loom's and try every order of their steps.

use crate::atomics::{AtomicBool, AtomicU64, AtomicUsize, Ordering, fence};

/// How many commands and bytes wait, and whether callers wait for less.
pub(crate) struct Taken {
    /// Commands in the upper bits, bytes in the lower.
    word: AtomicU64,
    commands: u64,
    bytes: u64,
    /// Those in line, who go before anybody new.
    in_line: AtomicUsize,
}

impl Taken {
    const SHIFT: u32 = 40;
    pub(crate) const COMMANDS: usize = 1 << 20;
    /// Twice this still fits below the commands.
    pub(crate) const BYTES: usize = (1 << 39) - 1;

    pub(crate) fn new(commands: usize, bytes: usize) -> Self {
        Self {
            word: AtomicU64::new(0),
            commands: commands as u64,
            bytes: bytes as u64,
            in_line: AtomicUsize::new(0),
        }
    }

    /// What a request takes, as [`Taken::leave`] wants it.  Shares add up.
    pub(crate) fn share(commands: usize, bytes: usize) -> u64 {
        ((commands as u64) << Self::SHIFT) | bytes as u64
    }

    /// Whether a request of this size can ever get in.
    pub(crate) fn fits(&self, commands: usize, bytes: usize) -> bool {
        commands as u64 <= self.commands && bytes as u64 <= self.bytes
    }

    fn try_enter(&self, share: u64) -> bool {
        const BYTES: u64 = (1 << Taken::SHIFT) - 1;
        let mut taken = self.word.load(Ordering::Relaxed);
        loop {
            // The parts cannot run into each other: each is within its limit,
            // and a request that is not never comes here.
            let after = taken + share;
            if after >> Self::SHIFT > self.commands || after & BYTES > self.bytes {
                return false;
            }
            match self
                .word
                .compare_exchange_weak(taken, after, Ordering::AcqRel, Ordering::Relaxed)
            {
                Ok(_) => return true,
                Err(now) => taken = now,
            }
        }
    }

    /// Get in at once, unless somebody was here before.
    pub(crate) fn enter(&self, share: u64) -> bool {
        self.in_line.load(Ordering::Relaxed) == 0 && self.try_enter(share)
    }

    pub(crate) fn line_up(&self) {
        self.in_line.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn step_out(&self) {
        self.in_line.fetch_sub(1, Ordering::Relaxed);
    }

    /// Get in, for the first in line.  If this finds no room, the next
    /// [`Taken::leave`] says that somebody waits.
    pub(crate) fn enter_from_line(&self, share: u64) -> bool {
        // Between `line_up` and the look at the word, as the other side has
        // one between the word and its look at the line.  One of the two sees
        // what the other did.
        fence(Ordering::SeqCst);
        self.try_enter(share)
    }

    /// Give a share back.  Says whether somebody in line has to be told.
    #[must_use]
    pub(crate) fn leave(&self, share: u64) -> bool {
        self.word.fetch_sub(share, Ordering::Release);
        fence(Ordering::SeqCst);
        self.in_line.load(Ordering::Relaxed) > 0
    }

    /// Commands and bytes currently reserved.  A snapshot can race a
    /// concurrent enter or leave; the observer never waits.
    pub(crate) fn occupancy(&self) -> (usize, usize) {
        const BYTES: u64 = (1 << Taken::SHIFT) - 1;
        let word = self.word.load(Ordering::Acquire);
        ((word >> Self::SHIFT) as usize, (word & BYTES) as usize)
    }
}

/// Word for the task that callers left whose requests may still wait.
pub(crate) struct Left(AtomicBool);

impl Left {
    pub(crate) fn new() -> Self {
        Self(AtomicBool::new(false))
    }

    /// After a caller left.  Whether the task has to be sent word: it was not
    /// already, or it has begun to look.
    #[must_use]
    pub(crate) fn tell(&self) -> bool {
        !self.0.swap(true, Ordering::AcqRel)
    }

    /// Before the task looks for all whose callers left.  It takes the word,
    /// and with it sees every caller that sent none because of it.
    pub(crate) fn hear(&self) {
        self.0.swap(false, Ordering::AcqRel);
    }
}

/// One decision per hand-off. Only the caller can withdraw, and only the
/// driver can dispatch. Neither can reverse the other's decision.
enum Dispatch {
    Waiting,
    Withdrawn,
    Sent,
}

pub(crate) struct Gone(AtomicUsize);

impl Gone {
    pub(crate) fn new() -> Self {
        Self(AtomicUsize::new(Dispatch::Waiting as usize))
    }

    /// The caller has its parcel back and is about to hand it over again.
    pub(crate) fn reset(&self) {
        self.0.store(Dispatch::Waiting as usize, Ordering::Relaxed);
    }

    fn decide(&self, decision: Dispatch) -> bool {
        self.0
            .compare_exchange(
                Dispatch::Waiting as usize,
                decision as usize,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    pub(crate) fn withdraw(&self) -> bool {
        self.decide(Dispatch::Withdrawn)
    }

    pub(crate) fn is_withdrawn(&self) -> bool {
        self.0.load(Ordering::Acquire) == Dispatch::Withdrawn as usize
    }

    /// Only a successful claim permits handing bytes to the connection.
    pub(crate) fn set(&self) -> bool {
        self.decide(Dispatch::Sent)
    }

    pub(crate) fn get(&self) -> bool {
        self.0.load(Ordering::Acquire) == Dispatch::Sent as usize
    }
}
