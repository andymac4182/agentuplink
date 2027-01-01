//! The words that callers and the connection's task share without a lock.
//!
//! They stand alone, with the atomics of `crate::atomics`, so that `loom/`
//! can build this very file with Loom's and try every order of their steps.

use crate::atomics::{AtomicBool, AtomicU64, AtomicUsize, Ordering, fence};

/// The common retained budget uses 20 reply bits and 44 byte bits.  This
/// covers 1,048,575 replies and just under 16 TiB.  Larger configured limits
/// use the wide fallback below instead of being truncated.
const RETAINED_REPLY_BITS: u32 = 20;
const RETAINED_BYTE_BITS: u32 = 64 - RETAINED_REPLY_BITS;
const RETAINED_BYTES_MASK: u64 = (1_u64 << RETAINED_BYTE_BITS) - 1;
const RETAINED_REPLY_ONE: u64 = 1_u64 << RETAINED_BYTE_BITS;
const RETAINED_MAX_REPLIES: usize = (1_usize << RETAINED_REPLY_BITS) - 1;
const RETAINED_MAX_BYTES: usize = RETAINED_BYTES_MASK as usize;

enum RetainedWords {
    Packed(AtomicU64),
    /// Configurations outside the packed field widths preserve their full
    /// `usize` limits with two counters. This is a cold configuration path.
    Wide {
        replies: AtomicUsize,
        bytes: AtomicUsize,
    },
}

/// A retained-reply slot and its byte budget in one word for normal limits.
///
/// Byte charges happen after a slot is reserved. A reply can therefore take
/// the packed byte total past its configured limit. If the aggregate ever
/// exceeds the 44-bit representation, `overflowed` closes further admission
/// until the outstanding slots drain; it never lets bytes carry into the
/// reply count. Custom limits above either packed width use `Wide`.
pub(crate) struct Retained {
    words: RetainedWords,
    replies_limit: usize,
    bytes_limit: usize,
    overflowed: AtomicBool,
    in_line: AtomicUsize,
}

impl Retained {
    pub(crate) fn new(replies: usize, bytes: usize) -> Self {
        let packed = replies <= RETAINED_MAX_REPLIES && bytes <= RETAINED_MAX_BYTES;
        Self {
            words: if packed {
                RetainedWords::Packed(AtomicU64::new(0))
            } else {
                RetainedWords::Wide {
                    replies: AtomicUsize::new(0),
                    bytes: AtomicUsize::new(0),
                }
            },
            replies_limit: replies.max(1),
            bytes_limit: bytes.max(1),
            overflowed: AtomicBool::new(false),
            in_line: AtomicUsize::new(0),
        }
    }

    /// Atomically reserve one reply slot when both limits have room.
    /// Returns the post-add occupancy for diagnostics peak tracking.
    pub(crate) fn enter(&self) -> Option<(usize, usize)> {
        (self.in_line.load(Ordering::Relaxed) == 0)
            .then(|| self.try_enter())
            .flatten()
    }

    fn try_enter(&self) -> Option<(usize, usize)> {
        match &self.words {
            RetainedWords::Packed(word) => {
                if self.overflowed.load(Ordering::Acquire) {
                    return None;
                }
                let mut current = word.load(Ordering::Relaxed);
                loop {
                    let replies = (current >> RETAINED_BYTE_BITS) as usize;
                    let bytes = (current & RETAINED_BYTES_MASK) as usize;
                    if replies >= self.replies_limit || bytes >= self.bytes_limit {
                        return None;
                    }
                    let after = current + RETAINED_REPLY_ONE;
                    match word.compare_exchange_weak(
                        current,
                        after,
                        Ordering::AcqRel,
                        Ordering::Relaxed,
                    ) {
                        Ok(_) => return Some((replies + 1, bytes)),
                        Err(now) => current = now,
                    }
                }
            }
            RetainedWords::Wide { replies, bytes } => {
                if bytes.load(Ordering::Acquire) >= self.bytes_limit {
                    return None;
                }
                let mut current = replies.load(Ordering::Relaxed);
                loop {
                    if current >= self.replies_limit {
                        return None;
                    }
                    match replies.compare_exchange_weak(
                        current,
                        current + 1,
                        Ordering::AcqRel,
                        Ordering::Relaxed,
                    ) {
                        Ok(_) => {
                            return Some((current + 1, bytes.load(Ordering::Acquire)));
                        }
                        Err(now) => current = now,
                    }
                }
            }
        }
    }

    pub(crate) fn line_up(&self) {
        self.in_line.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn step_out(&self) {
        self.in_line.fetch_sub(1, Ordering::Relaxed);
    }

    pub(crate) fn waiting(&self) -> bool {
        self.in_line.load(Ordering::Relaxed) > 0
    }

    /// First waiting reservation: either gets room, or the next leave tells it.
    pub(crate) fn enter_from_line(&self) -> Option<(usize, usize)> {
        fence(Ordering::SeqCst);
        self.try_enter()
    }

    /// Replace one held slot's old byte charge with its new charge.
    pub(crate) fn charge(&self, old: usize, new: usize) {
        match &self.words {
            RetainedWords::Packed(word) => {
                if self.overflowed.load(Ordering::Acquire) {
                    return;
                }
                let mut current = word.load(Ordering::Relaxed);
                loop {
                    let used = (current & RETAINED_BYTES_MASK) as usize;
                    let Some(after_bytes) = used
                        .checked_sub(old)
                        .and_then(|value| value.checked_add(new))
                    else {
                        self.overflowed.store(true, Ordering::Release);
                        return;
                    };
                    if after_bytes > RETAINED_MAX_BYTES {
                        self.overflowed.store(true, Ordering::Release);
                        return;
                    }
                    let after = (current & !RETAINED_BYTES_MASK) | after_bytes as u64;
                    match word.compare_exchange_weak(
                        current,
                        after,
                        Ordering::AcqRel,
                        Ordering::Relaxed,
                    ) {
                        Ok(_) => return,
                        Err(now) => current = now,
                    }
                }
            }
            RetainedWords::Wide { bytes, .. } => {
                adjust(bytes, old, new);
            }
        }
    }

    /// Release one held slot and its byte charge.
    pub(crate) fn leave(&self, charged: usize) -> bool {
        match &self.words {
            RetainedWords::Packed(word) => {
                let mut current = word.load(Ordering::Relaxed);
                loop {
                    let replies = (current >> RETAINED_BYTE_BITS) as usize;
                    debug_assert!(replies > 0, "retained reply slot underflow");
                    let after_replies = replies.saturating_sub(1);
                    let after = if self.overflowed.load(Ordering::Acquire) {
                        if after_replies == 0 {
                            0
                        } else {
                            current - RETAINED_REPLY_ONE
                        }
                    } else {
                        let used = (current & RETAINED_BYTES_MASK) as usize;
                        let after_bytes = used.saturating_sub(charged);
                        ((after_replies as u64) << RETAINED_BYTE_BITS) | after_bytes as u64
                    };
                    match word.compare_exchange_weak(
                        current,
                        after,
                        Ordering::AcqRel,
                        Ordering::Relaxed,
                    ) {
                        Ok(_) => {
                            if after_replies == 0 {
                                self.overflowed.store(false, Ordering::Release);
                            }
                            break;
                        }
                        Err(now) => current = now,
                    }
                }
            }
            RetainedWords::Wide { replies, bytes } => {
                adjust(bytes, charged, 0);
                let previous = replies.fetch_sub(1, Ordering::AcqRel);
                debug_assert!(previous > 0, "retained reply slot underflow");
            }
        }
        fence(Ordering::SeqCst);
        self.in_line.load(Ordering::Relaxed) > 0
    }

    pub(crate) fn occupancy(&self) -> (usize, usize) {
        match &self.words {
            RetainedWords::Packed(word) => {
                let current = word.load(Ordering::Acquire);
                (
                    (current >> RETAINED_BYTE_BITS) as usize,
                    (current & RETAINED_BYTES_MASK) as usize,
                )
            }
            RetainedWords::Wide { replies, bytes } => (
                replies.load(Ordering::Acquire),
                bytes.load(Ordering::Acquire),
            ),
        }
    }
}

fn adjust(counter: &AtomicUsize, old: usize, new: usize) {
    let mut current = counter.load(Ordering::Relaxed);
    loop {
        let after = current.saturating_sub(old).saturating_add(new);
        match counter.compare_exchange_weak(current, after, Ordering::AcqRel, Ordering::Relaxed) {
            Ok(_) => return,
            Err(now) => current = now,
        }
    }
}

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

    fn try_enter(&self, share: u64) -> Option<(usize, usize)> {
        const BYTES: u64 = (1 << Taken::SHIFT) - 1;
        let mut taken = self.word.load(Ordering::Relaxed);
        loop {
            // The parts cannot run into each other: each is within its limit,
            // and a request that is not never comes here.
            let after = taken + share;
            if after >> Self::SHIFT > self.commands || after & BYTES > self.bytes {
                return None;
            }
            match self
                .word
                .compare_exchange_weak(taken, after, Ordering::AcqRel, Ordering::Relaxed)
            {
                Ok(_) => return Some(((after >> Self::SHIFT) as usize, (after & BYTES) as usize)),
                Err(now) => taken = now,
            }
        }
    }

    /// Get in at once, unless somebody was here before.
    #[allow(dead_code)]
    pub(crate) fn enter(&self, share: u64) -> bool {
        self.enter_occupancy(share).is_some()
    }

    /// Get in and return post-add occupancy for peak tracking.
    pub(crate) fn enter_occupancy(&self, share: u64) -> Option<(usize, usize)> {
        (self.in_line.load(Ordering::Relaxed) == 0)
            .then(|| self.try_enter(share))
            .flatten()
    }

    pub(crate) fn line_up(&self) {
        self.in_line.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn step_out(&self) {
        self.in_line.fetch_sub(1, Ordering::Relaxed);
    }

    /// Get in, for the first in line.  If this finds no room, the next
    /// [`Taken::leave`] says that somebody waits.
    #[allow(dead_code)]
    pub(crate) fn enter_from_line(&self, share: u64) -> bool {
        self.enter_from_line_occupancy(share).is_some()
    }

    pub(crate) fn enter_from_line_occupancy(&self, share: u64) -> Option<(usize, usize)> {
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
