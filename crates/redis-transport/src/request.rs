//! Commands, written as they go on the wire, and the parcel they travel in.
//!
//! One buffer takes a command to the connection and its answer back.  The
//! buffer, and the way back, are kept for the next command of the same
//! thread, so a command on a warm thread allocates nothing.

mod arity;
mod placement;

pub(crate) use arity::digits;
use arity::finish_count;
use placement::{place_by_name, place_of};
use std::{cell::RefCell, num::NonZeroUsize, sync::Arc};

use tokio::time::Instant;

pub use placement::Place;

use crate::{
    error::Error,
    owner::FastTicket,
    recycle::Home,
    reply::{Value, Values},
    words::Gone,
};

/// Room for `*<count>\r\n` with one digit, which most commands have.
const HEAD: usize = 4;
/// Callers a thread keeps for its next commands, and the most room that their
/// buffers have together.
const KEPT: usize = 1024;
const KEPT_BYTES: usize = 1024 * 1024;
/// After so many commands a thread gives up half of the callers that it had
/// no use for in all that time.
const LOOK_BACK: u32 = 1024;
pub(crate) const FIRST_BUFFER: usize = 512;
/// A buffer with more room than this is not kept.
const KEPT_BUFFER: usize = 128 * 1024;
/// A buffer with more room than this does not stay with a much smaller answer,
/// which its caller may hold for long.
pub(crate) const LOOSE_BUFFER: usize = 8 * 1024;

/// ASCII pairs used when writing decimal RESP counts and lengths.
pub(crate) const DEC2: &[u8; 200] = b"00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899";

#[inline]
fn write_u64_dec(buf: &mut [u8; 20], mut number: u64) -> &[u8] {
    let mut at = buf.len();
    while number >= 100 {
        let pair = (number % 100) as usize * 2;
        at -= 2;
        buf[at..at + 2].copy_from_slice(&DEC2[pair..pair + 2]);
        number /= 100;
    }
    if number < 10 {
        at -= 1;
        buf[at] = b'0' + number as u8;
    } else {
        let pair = number as usize * 2;
        at -= 2;
        buf[at..at + 2].copy_from_slice(&DEC2[pair..pair + 2]);
    }
    &buf[at..]
}

#[inline]
pub(crate) fn write_usize_dec(buf: &mut [u8; 20], number: usize) -> &[u8] {
    write_u64_dec(buf, number as u64)
}

#[inline(always)]
pub(crate) fn copy_short(dst: &mut [u8], src: &[u8]) {
    let n = src.len();
    debug_assert_eq!(dst.len(), n);
    if (16..=32).contains(&n) {
        dst[..16].copy_from_slice(&src[..16]);
        dst[n - 16..n].copy_from_slice(&src[n - 16..n]);
    } else if (33..=64).contains(&n) {
        dst[..16].copy_from_slice(&src[..16]);
        dst[16..32].copy_from_slice(&src[16..32]);
        dst[n - 32..n - 16].copy_from_slice(&src[n - 32..n - 16]);
        dst[n - 16..n].copy_from_slice(&src[n - 16..n]);
    } else if (8..=15).contains(&n) {
        dst[..8].copy_from_slice(&src[..8]);
        dst[n - 8..n].copy_from_slice(&src[n - 8..n]);
    } else if (4..=7).contains(&n) {
        dst[..4].copy_from_slice(&src[..4]);
        dst[n - 4..n].copy_from_slice(&src[n - 4..n]);
    } else if n <= 3 {
        if n >= 2 {
            dst[0] = src[0];
            dst[1] = src[1];
        }
        if n & 1 != 0 {
            dst[n - 1] = src[n - 1];
        }
    } else {
        dst[..n].copy_from_slice(src);
    }
}

#[inline(always)]
pub(crate) fn extend_short(bytes: &mut Vec<u8>, src: &[u8]) {
    let n = src.len();
    if n > 64 {
        bytes.extend_from_slice(src);
        return;
    }
    if bytes.capacity() - bytes.len() < n {
        reserve_cold(bytes, n);
    }
    let (chunks, mut rem) = src.as_chunks::<16>();
    for chunk in chunks {
        bytes.extend_from_slice(chunk);
    }
    if rem.len() >= 8 {
        let part: [u8; 8] = rem[..8].try_into().expect("8 bytes");
        bytes.extend_from_slice(&part);
        rem = &rem[8..];
    }
    if rem.len() >= 4 {
        let part: [u8; 4] = rem[..4].try_into().expect("4 bytes");
        bytes.extend_from_slice(&part);
        rem = &rem[4..];
    }
    if rem.len() >= 2 {
        let part: [u8; 2] = rem[..2].try_into().expect("2 bytes");
        bytes.extend_from_slice(&part);
        rem = &rem[2..];
    }
    if let [last] = rem {
        bytes.push(*last);
    }
}

#[inline(always)]
pub(crate) fn extend_short_crlf(bytes: &mut Vec<u8>, src: &[u8]) {
    let n = src.len();
    if n > 64 {
        bytes.extend_from_slice(src);
        bytes.extend_from_slice(b"\r\n");
        return;
    }
    let needed = n + 2;
    if bytes.capacity() - bytes.len() < needed {
        reserve_cold(bytes, needed);
    }
    let (chunks, mut rem) = src.as_chunks::<16>();
    for chunk in chunks {
        bytes.extend_from_slice(chunk);
    }
    if rem.len() >= 8 {
        let part: [u8; 8] = rem[..8].try_into().expect("8 bytes");
        bytes.extend_from_slice(&part);
        rem = &rem[8..];
    }
    if rem.len() >= 4 {
        let part: [u8; 4] = rem[..4].try_into().expect("4 bytes");
        bytes.extend_from_slice(&part);
        rem = &rem[4..];
    }
    match rem {
        [] => bytes.extend_from_slice(b"\r\n"),
        [last] => bytes.extend_from_slice(&[*last, b'\r', b'\n']),
        [first, last] => bytes.extend_from_slice(&[*first, *last, b'\r', b'\n']),
        [first, middle, last] => {
            bytes.extend_from_slice(&[*first, *middle, *last, b'\r', b'\n']);
        }
        _ => unreachable!("short field remainder is at most three bytes"),
    }
}

#[cold]
#[inline(never)]
fn reserve_cold(bytes: &mut Vec<u8>, needed: usize) {
    bytes.reserve(needed);
}

#[cold]
#[inline(never)]
fn write_argument_long(bytes: &mut Vec<u8>, argument: &[u8]) {
    let header = 1 + digits(argument.len()) + 2;
    bytes.reserve(header + argument.len() + 2);
    bytes.push(b'$');
    let mut decimal = [0; 20];
    bytes.extend_from_slice(write_usize_dec(&mut decimal, argument.len()));
    bytes.extend_from_slice(b"\r\n");
    bytes.extend_from_slice(argument);
    bytes.extend_from_slice(b"\r\n");
}

#[inline(always)]
fn write_argument(bytes: &mut Vec<u8>, argument: &[u8]) {
    let length = argument.len();
    if length < 100 {
        let needed = length + 7;
        if bytes.capacity() - bytes.len() < needed {
            reserve_cold(bytes, needed);
        }
        if length < 10 {
            let header = [b'$', b'0' + length as u8, b'\r', b'\n'];
            bytes.extend_from_slice(&header);
        } else {
            let pair = length * 2;
            let header = [b'$', DEC2[pair], DEC2[pair + 1], b'\r', b'\n'];
            bytes.extend_from_slice(&header);
        }
        extend_short_crlf(bytes, argument);
    } else {
        write_argument_long(bytes, argument);
    }
}

/// Room for `more` bytes of a request.  How many there will be nobody knows,
/// so a small buffer grows in large steps.
#[inline]
fn widen(bytes: &mut Vec<u8>, more: usize) {
    if bytes.capacity() - bytes.len() < more {
        let step = (bytes.capacity() * 3).clamp(FIRST_BUFFER, 4 * LOOSE_BUFFER);
        bytes.reserve(more.max(step));
    }
}

/// What goes to the connection's task and comes back.
pub(crate) struct Parcel {
    /// The command, and on the way back Redis's answer.
    pub(crate) bytes: Vec<u8>,
    pub(crate) commands: usize,
    pub(crate) deadline: Instant,
    /// Optional per-request wire reply byte cap (in addition to `ReplyLimits`).
    pub(crate) reply_limit: Option<usize>,
    /// Keeps the owner's direct gate closed until this parcel is fully drained.
    pub(crate) fast_ticket: Option<FastTicket>,
    /// Lower bound used to keep owner read batches within their reply budget.
    pub(crate) read_batch_hint: Option<NonZeroUsize>,
    /// Keep the direct ordering ticket through a top-level NOSCRIPT reply.
    pub(crate) keep_ticket_on_noscript: bool,
    pub(crate) outcome: Result<(), Error>,
    /// Set in the step that hands the command to the connection.
    sent_override: Option<Arc<Gone>>,
    /// Shared schedule tests observe the driver's one-winner transition.
    #[cfg(test)]
    pub(crate) sent: Arc<Gone>,
    back: Option<Arc<Home>>,
}

impl Parcel {
    pub(crate) fn fresh() -> Self {
        Self {
            bytes: Vec::new(),
            commands: 0,
            deadline: Instant::now(),
            reply_limit: None,
            fast_ticket: None,
            read_batch_hint: None,
            keep_ticket_on_noscript: false,
            outcome: Ok(()),
            sent_override: None,
            #[cfg(test)]
            sent: Arc::new(Gone::new()),
            back: None,
        }
    }

    pub(crate) fn set_sent(&self) -> bool {
        let set = self
            .sent_override
            .as_deref()
            .or_else(|| self.back.as_deref().map(|home| &home.sent))
            .is_some_and(Gone::set);
        #[cfg(test)]
        if set {
            let _ = self.sent.set();
        }
        set
    }

    /// Whether nobody waits for the answer any more.
    pub(crate) fn abandoned(&self) -> bool {
        self.back
            .as_ref()
            .is_none_or(|home| Arc::strong_count(home) == 1)
    }

    pub(crate) fn go_back(mut self: Box<Self>, outcome: Result<(), Error>) {
        let definitely_unsent = outcome
            .as_ref()
            .err()
            .is_some_and(|error| error.sent() == crate::error::Sent::No);
        let keep_for_noscript = self.keep_ticket_on_noscript
            && outcome.is_ok()
            && self.commands == 1
            && self.bytes.starts_with(b"-NOSCRIPT")
            && matches!(self.bytes.get(9), Some(b' ' | b'\r'));
        self.keep_ticket_on_noscript = false;
        self.outcome = outcome;
        if !definitely_unsent && !keep_for_noscript {
            // The driver has consumed every reply owed by this request. The
            // caller can now be cancelled without holding the owner gate closed.
            self.fast_ticket = None;
            self.read_batch_hint = None;
        }
        // Never leave the parcel in a slot the caller has already dropped.
        if let Some(back) = self.back.take()
            && Arc::strong_count(&back) > 1
        {
            back.publish(Some(self));
        }
    }
}

impl Drop for Parcel {
    fn drop(&mut self) {
        // The caller keeps its home for reuse, so signal a lost parcel
        // explicitly. Only an outstanding shared command has a home.
        if let Some(back) = self.back.take()
            && Arc::strong_count(&back) > 1
        {
            back.publish(None);
        }
    }
}

/// A caller's side: its parcel when that is here, and where it comes back.
pub(crate) struct Caller {
    parcel: Option<Box<Parcel>>,
    home: Arc<Home>,
    sent_override: Option<Arc<Gone>>,
}

/// What a thread keeps.  The last one kept is the next one used, so those at
/// the bottom are the ones that only a larger crowd needed.
struct Kept {
    callers: Vec<Caller>,
    bytes: usize,
    /// So many at the bottom have no buffer.
    bare: usize,
    /// The fewest there were since the last look back, and when the next is.
    fewest: usize,
    until: u32,
    /// When buffers have to go, how large they are: a caller without one gets
    /// one like that, instead of one that has to grow.
    typical: usize,
}

impl Kept {
    fn take(&mut self) -> Caller {
        self.until -= 1;
        if self.until == 0 {
            self.look_back();
        }
        let mut caller = self.callers.pop().unwrap_or_else(Caller::new);
        self.fewest = self.fewest.min(self.callers.len());
        self.bare = self.bare.min(self.callers.len());
        self.bytes -= caller.room();
        if caller.room() == 0
            && let Some(parcel) = caller.parcel_mut()
        {
            parcel.bytes = Vec::with_capacity(self.typical);
        }
        caller
    }

    #[cold]
    fn look_back(&mut self) {
        let idle = self.fewest.min(self.callers.len()).div_ceil(2);
        for caller in self.callers.drain(..idle) {
            self.bytes -= caller.room();
        }
        self.bare = self.bare.saturating_sub(idle);
        self.fewest = self.callers.len();
        self.until = LOOK_BACK;
        self.typical = FIRST_BUFFER;
    }

    fn keep(&mut self, mut caller: Caller) {
        if self.callers.len() >= KEPT {
            caller.give_up_buffer();
            return;
        }
        let room = caller.room();
        if self.bytes + room > KEPT_BYTES {
            self.typical = room.max(FIRST_BUFFER);
        }
        while self.bytes + room > KEPT_BYTES {
            // The one that was used the longest ago gives up its buffer.
            let Some(oldest) = self.callers.get_mut(self.bare) else {
                caller.give_up_buffer();
                break;
            };
            self.bytes -= oldest.room();
            oldest.give_up_buffer();
            self.bare += 1;
        }
        self.bytes += caller.room();
        self.callers.push(caller);
    }
}

thread_local! {
    static KEPT_HERE: RefCell<Kept> = const {
        RefCell::new(Kept {
            callers: Vec::new(),
            bytes: 0,
            bare: 0,
            fewest: 0,
            until: LOOK_BACK,
            typical: FIRST_BUFFER,
        })
    };
}

impl Caller {
    fn take() -> Self {
        KEPT_HERE
            .try_with(|kept| kept.borrow_mut().take())
            .unwrap_or_else(|_| Self::new())
    }

    #[cold]
    fn give_up_buffer(&mut self) {
        if let Some(parcel) = self.parcel_mut() {
            let capacity = parcel.bytes.capacity();
            if LOOSE_BUFFER < capacity && capacity <= KEPT_BUFFER {
                crate::recycle::keep_large(std::mem::take(&mut parcel.bytes));
            } else {
                parcel.bytes = Vec::new();
            }
        }
    }

    fn room(&self) -> usize {
        let parcel = self.parcel.as_deref();
        parcel.map_or(0, |parcel| parcel.bytes.capacity())
    }

    fn new() -> Self {
        let home = Home::new();
        Self {
            parcel: Some(Box::new(Parcel::fresh())),
            home,
            sent_override: None,
        }
    }

    fn sent(&self) -> &Gone {
        self.sent_override.as_deref().unwrap_or(&self.home.sent)
    }

    /// Give the parcel away and wait until it comes back.  `None` if whoever
    /// had it is gone.
    pub(crate) async fn come_back(&mut self) -> Option<&mut Parcel> {
        let parcel = self.home.recv().await?;
        Some(self.parcel.insert(parcel))
    }

    pub(crate) fn hand_over(&mut self, deadline: Instant) -> Option<Box<Parcel>> {
        let mut parcel = self.parcel.take()?;
        parcel.deadline = deadline;
        parcel.reply_limit = None;
        parcel.back = Some(Arc::clone(&self.home));
        parcel.sent_override = self.sent_override.clone();
        self.sent().reset();
        Some(parcel)
    }

    pub(crate) fn hand_over_with_sent(
        &mut self,
        deadline: Instant,
        sent: Arc<Gone>,
    ) -> Option<Box<Parcel>> {
        let mut parcel = self.parcel.take()?;
        parcel.deadline = deadline;
        parcel.reply_limit = None;
        parcel.back = Some(Arc::clone(&self.home));
        self.sent_override = Some(Arc::clone(&sent));
        parcel.sent_override = Some(sent);
        Some(parcel)
    }

    /// Whether the command had left.  Only for a caller whose parcel is lost.
    pub(crate) fn had_left(&self) -> bool {
        self.sent().get()
    }

    pub(crate) fn withdraw(&self) -> bool {
        self.sent().withdraw()
    }

    pub(crate) fn was_withdrawn(&self) -> bool {
        self.sent().is_withdrawn()
    }

    pub(crate) fn put_back(&mut self, mut parcel: Box<Parcel>) {
        parcel.back = None;
        parcel.sent_override = None;
        self.parcel = Some(parcel);
    }

    #[cfg(test)]
    pub(crate) fn home_count(&self) -> usize {
        Arc::strong_count(&self.home)
    }

    #[cfg(test)]
    pub(crate) fn home_empty(&self) -> bool {
        self.home.is_empty()
    }

    pub(crate) fn parcel_mut(&mut self) -> Option<&mut Parcel> {
        self.parcel.as_deref_mut()
    }

    /// Change a buffer that is much too large for the answer in it for a small
    /// one: that of a kept caller, which costs nothing, or a new one.
    #[cold]
    fn fit(&mut self) {
        let Some(parcel) = self.parcel_mut() else {
            return;
        };
        let (length, room) = (parcel.bytes.len(), parcel.bytes.capacity());
        if room <= LOOSE_BUFFER || length > room / 8 {
            return;
        }
        let changed = KEPT_HERE.try_with(|kept| {
            let mut kept = kept.borrow_mut();
            let Kept { callers, bytes, .. } = &mut *kept;
            let Some(other) = callers.last_mut().and_then(Caller::parcel_mut) else {
                return false;
            };
            let small = other.bytes.capacity();
            if small < length || small > LOOSE_BUFFER || *bytes - small + room > KEPT_BYTES {
                return false;
            }
            other.bytes.extend_from_slice(&parcel.bytes);
            parcel.bytes.clear();
            std::mem::swap(&mut other.bytes, &mut parcel.bytes);
            *bytes = *bytes - small + room;
            true
        });
        if changed != Ok(true) {
            parcel.bytes.shrink_to(length.max(FIRST_BUFFER));
        }
    }

    /// Keep the caller for the next command of this thread.
    pub(crate) fn keep(mut self) {
        let Some(parcel) = self.parcel_mut() else {
            return;
        };
        parcel.fast_ticket = None;
        parcel.read_batch_hint = None;
        parcel.keep_ticket_on_noscript = false;
        parcel.commands = 0;
        parcel.bytes.clear();
        if parcel.bytes.capacity() > KEPT_BUFFER {
            parcel.bytes = Vec::new();
        }
        self.sent_override = None;
        let _ = KEPT_HERE.try_with(|kept| kept.borrow_mut().keep(self));
    }
}

/// One Redis command, or several that go one after the other in one piece.
///
/// `Debug` shows numbers and never an argument, which can hold a key, a
/// script or a password.
pub struct Request {
    caller: Option<Caller>,
    /// Where the last command begins, its encoded count width, and its
    /// arguments so far.
    head: usize,
    head_digits: usize,
    arguments: usize,
    /// Where its commands may run by their names, and whether that takes a
    /// look at their arguments too.
    place: Place,
    look: bool,
    /// A lone short `GET` is written in one pass once its key arrives.
    short_get: bool,
}

#[derive(Clone, Copy)]
pub(crate) struct RequestParts {
    head: usize,
    head_digits: usize,
    arguments: usize,
    place: Place,
    look: bool,
    short_get: bool,
}

impl Request {
    /// A command by its name, for example `GET`.
    #[must_use]
    pub fn new(name: &str) -> Self {
        let mut request = Self {
            caller: Some(Caller::take()),
            head: 0,
            head_digits: 1,
            arguments: 0,
            place: Place::Shared,
            look: false,
            short_get: false,
        };
        request.begin(name);
        request
    }

    /// One more command after this one.  Nobody else's comes in between, but
    /// Redis can run other connections' commands there.
    #[inline]
    #[must_use]
    pub fn and(mut self, name: &str) -> Self {
        self.finish();
        self.begin(name);
        self
    }

    /// The same command with one more argument.
    #[must_use]
    pub fn arg(mut self, argument: impl AsRef<[u8]>) -> Self {
        self.push(argument.as_ref());
        self
    }

    /// The same command with these arguments added.
    #[must_use]
    pub fn args<A: AsRef<[u8]>>(mut self, arguments: impl IntoIterator<Item = A>) -> Self {
        let mut arguments = arguments.into_iter();
        if self.short_get {
            let Some(argument) = arguments.next() else {
                return self;
            };
            let argument = argument.as_ref();
            if self.arguments == 1 && argument.len() < 100 {
                self.arguments = 2;
                if let Some(parcel) = self.parcel() {
                    write_short_get(&mut parcel.bytes, argument);
                }
            } else {
                self.push(argument);
            }
            for argument in arguments {
                self.push(argument.as_ref());
            }
            return self;
        }

        let (lower, _) = arguments.size_hint();
        let expected = self.arguments.saturating_add(lower);
        let head_digits = self.head_digits;
        if let Some(wider_at) = 10usize.checked_pow(self.head_digits as u32)
            && expected >= wider_at
        {
            let required = digits(expected);
            if required > head_digits {
                self.reserve_head_digits(required);
            }
        }
        let mut count = self.arguments;
        let Some(parcel) = self.parcel() else {
            return self;
        };
        {
            let bytes = &mut parcel.bytes;
            let reserve = lower.saturating_mul(16).min(32 * 1024);
            if bytes.capacity().saturating_sub(bytes.len()) < reserve {
                reserve_cold(bytes, reserve);
            }
            if lower >= 4 {
                let mut stage = [0u8; 512];
                let mut pos = 0usize;
                for argument in arguments {
                    count = count.saturating_add(1);
                    let argument = argument.as_ref();
                    let length = argument.len();
                    if length > 240 {
                        if pos != 0 {
                            bytes.extend_from_slice(&stage[..pos]);
                            pos = 0;
                        }
                        write_argument(bytes, argument);
                        continue;
                    }
                    let digits = if length < 10 {
                        1
                    } else if length < 100 {
                        2
                    } else {
                        3
                    };
                    let needed = length + digits + 5;
                    if stage.len() - pos < needed {
                        bytes.extend_from_slice(&stage[..pos]);
                        pos = 0;
                    }
                    stage[pos] = b'$';
                    pos += 1;
                    if length < 10 {
                        stage[pos] = b'0' + length as u8;
                        pos += 1;
                    } else if length < 100 {
                        let pair = length * 2;
                        stage[pos..pos + 2].copy_from_slice(&DEC2[pair..pair + 2]);
                        pos += 2;
                    } else {
                        stage[pos] = b'0' + (length / 100) as u8;
                        let pair = (length % 100) * 2;
                        stage[pos + 1..pos + 3].copy_from_slice(&DEC2[pair..pair + 2]);
                        pos += 3;
                    }
                    stage[pos..pos + 2].copy_from_slice(b"\r\n");
                    pos += 2;
                    copy_short(&mut stage[pos..pos + length], argument);
                    pos += length;
                    stage[pos..pos + 2].copy_from_slice(b"\r\n");
                    pos += 2;
                }
                if pos != 0 {
                    bytes.extend_from_slice(&stage[..pos]);
                }
            } else {
                for argument in arguments {
                    count = count.saturating_add(1);
                    write_argument(bytes, argument.as_ref());
                }
            }
        }
        self.arguments = count;
        self
    }

    /// The same command with a number added.
    #[must_use]
    pub fn number(self, number: i64) -> Self {
        let mut text = [0; 20];
        let bytes = write_u64_dec(&mut text, number.unsigned_abs());
        let start = 20 - bytes.len();
        if number < 0 {
            text[start - 1] = b'-';
            self.arg(&text[start - 1..])
        } else {
            self.arg(bytes)
        }
    }

    fn parcel(&mut self) -> Option<&mut Parcel> {
        self.caller.as_mut()?.parcel_mut()
    }

    /// Finish encoding and copy the frame so a later attempt can send it again.
    pub(crate) fn duplicate(&mut self) -> Option<Self> {
        self.finish();
        let parcel = self.caller.as_ref()?.parcel.as_deref()?;
        let mut copy = Self {
            caller: Some(Caller::take()),
            head: self.head,
            head_digits: self.head_digits,
            arguments: self.arguments,
            place: self.place,
            look: self.look,
            short_get: false,
        };
        let dest = copy.caller.as_mut()?.parcel_mut()?;
        dest.bytes.clone_from(&parcel.bytes);
        dest.commands = parcel.commands;
        Some(copy)
    }

    pub(crate) fn command_count(&self) -> usize {
        self.caller
            .as_ref()
            .and_then(|caller| caller.parcel.as_deref())
            .map_or(0, |parcel| parcel.commands)
    }

    pub(crate) fn encoded_len(&mut self) -> usize {
        self.finish();
        self.caller
            .as_ref()
            .and_then(|caller| caller.parcel.as_deref())
            .map_or(0, |parcel| parcel.bytes.len())
    }

    /// Lower bound on the RESP2 reply size for this request. Never overestimates
    /// a valid Redis reply: `GET` replies are at least 5 bytes (`$-1\r\n`),
    /// `MGET` replies are at least 4 bytes (`*0\r\n`), and every RESP2 frame is
    /// at least [`crate::reply::LEAST`] (3) bytes.
    pub(crate) fn min_reply_bytes(&mut self) -> usize {
        if self.short_get && self.command_count() == 1 {
            return 5;
        }
        self.finish();
        let Some(parcel) = self
            .caller
            .as_ref()
            .and_then(|caller| caller.parcel.as_deref())
        else {
            return 0;
        };
        let mut total = 0usize;
        for command in Values::new(&parcel.bytes, parcel.commands) {
            let min = match command {
                Value::Array(mut words) => match words.next() {
                    Some(Value::Bulk(name)) if name.eq_ignore_ascii_case(b"GET") => 5,
                    Some(Value::Bulk(name)) if name.eq_ignore_ascii_case(b"MGET") => 4,
                    _ => crate::reply::LEAST,
                },
                _ => crate::reply::LEAST,
            };
            total = total.saturating_add(min);
        }
        total
    }

    /// Append all finished commands from `other` into `self` for pipelining.
    pub(crate) fn append_request(&mut self, other: &mut Self) -> bool {
        self.finish();
        other.finish();
        let Some(other_parcel) = other.caller.as_ref().and_then(|c| c.parcel.as_deref()) else {
            return false;
        };
        let Some(dest) = self.caller.as_mut().and_then(Caller::parcel_mut) else {
            return false;
        };
        self.head = dest.bytes.len() + other.head;
        self.head_digits = other.head_digits;
        self.arguments = other.arguments;
        dest.bytes.extend_from_slice(&other_parcel.bytes);
        dest.commands = dest.commands.saturating_add(other_parcel.commands);
        self.place = self.place.combine(other.place);
        self.look |= other.look;
        self.short_get = false;
        true
    }

    #[inline]
    fn begin(&mut self, name: &str) {
        self.arguments = 1;
        self.head_digits = 1;
        if name == "GET" {
            self.short_get = true;
            let head = if let Some(parcel) = self.parcel() {
                let head = parcel.bytes.len();
                parcel.commands += 1;
                Some(head)
            } else {
                None
            };
            if let Some(head) = head {
                self.head = head;
            }
            return;
        }
        match place_by_name(name.as_bytes()) {
            Some(place) => self.place = self.place.combine(place),
            None => self.look = true,
        }
        let mut head = 0;
        if let Some(parcel) = self.parcel() {
            head = parcel.bytes.len();
            write_begin(&mut parcel.bytes, name.as_bytes());
            parcel.commands = if head == 0 { 1 } else { parcel.commands + 1 };
        }
        self.head = head;
    }

    #[inline]
    fn push(&mut self, argument: &[u8]) {
        if !self.short_get {
            self.arguments = self.arguments.saturating_add(1);
            if let Some(parcel) = self.parcel() {
                write_argument(&mut parcel.bytes, argument);
            }
            return;
        }
        if self.short_get && self.arguments == 1 {
            self.arguments = 2;
            if argument.len() < 100 {
                if let Some(parcel) = self.parcel() {
                    write_short_get(&mut parcel.bytes, argument);
                }
                return;
            }
            self.rewrite_get(argument, None);
            return;
        }
        if self.short_get && self.arguments >= 2 {
            let head = self.head;
            let key = self
                .parcel()
                .and_then(|parcel| short_get_key(&parcel.bytes[head..]))
                .map(<[u8]>::to_vec);
            if let Some(key) = key {
                self.rewrite_get(&key, Some(argument));
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn reserve_head_digits(&mut self, new_digits: usize) {
        let old_digits = self.head_digits;
        if new_digits <= old_digits {
            return;
        }
        let head = self.head;
        let Some(parcel) = self.parcel() else {
            return;
        };
        let end = parcel.bytes.len();
        parcel.bytes.resize(end + new_digits - old_digits, 0);
        parcel
            .bytes
            .copy_within(head + 1 + old_digits..end, head + 1 + new_digits);
        self.head_digits = new_digits;
    }

    #[cold]
    #[inline(never)]
    fn rewrite_get(&mut self, key: &[u8], extra: Option<&[u8]>) {
        self.short_get = false;
        let head = self.head;
        if let Some(parcel) = self.parcel() {
            parcel.bytes.truncate(head);
            widen(&mut parcel.bytes, HEAD);
            parcel.bytes.extend_from_slice(b"*0\r\n");
        }
        self.arguments = 0;
        self.head_digits = 1;
        self.push(b"GET");
        self.push(key);
        if let Some(extra) = extra {
            self.push(extra);
        }
    }

    /// Write the count of the last command where it belongs.
    #[inline]
    fn finish(&mut self) {
        if self.short_get {
            let head = self.head;
            if self.arguments < 2
                && let Some(parcel) = self.parcel()
            {
                parcel.bytes.truncate(head);
                parcel.bytes.extend_from_slice(b"*1\r\n$3\r\nGET\r\n");
            }
            self.short_get = false;
            return;
        }
        let (head, arguments) = (self.head, self.arguments);
        let old_digits = self.head_digits;
        if arguments < 10 && old_digits == 1 {
            if let Some(parcel) = self.parcel() {
                parcel.bytes[head + 1] = b'0' + arguments as u8;
            }
            return;
        }
        let new_digits = digits(arguments);
        let Some(parcel) = self.parcel() else {
            self.head_digits = new_digits;
            return;
        };
        let width = if new_digits < old_digits {
            let end = parcel.bytes.len();
            parcel
                .bytes
                .copy_within(head + 1 + old_digits..end, head + 1 + new_digits);
            parcel.bytes.truncate(end - (old_digits - new_digits));
            new_digits
        } else {
            old_digits
        };
        self.head_digits = finish_count(&mut parcel.bytes, head, width, arguments);
    }

    /// The whole request, ready to go.
    pub(crate) fn close(mut self) -> Option<Caller> {
        self.finish();
        self.caller.take()
    }

    /// Move the caller out while retaining the encoder state needed to put a
    /// definitely unclaimed request back together.
    pub(crate) fn into_parts(mut self) -> Option<(Caller, RequestParts)> {
        self.finish();
        let parts = RequestParts {
            head: self.head,
            head_digits: self.head_digits,
            arguments: self.arguments,
            place: self.place,
            look: self.look,
            short_get: self.short_get,
        };
        self.caller.take().map(|caller| (caller, parts))
    }

    pub(crate) fn from_parts(caller: Caller, parts: RequestParts) -> Self {
        Self {
            caller: Some(caller),
            head: parts.head,
            head_digits: parts.head_digits,
            arguments: parts.arguments,
            place: parts.place,
            look: parts.look,
            short_get: parts.short_get,
        }
    }

    pub(crate) fn attach_fast_ticket(
        &mut self,
        ticket: FastTicket,
        read_batch_hint: Option<usize>,
        keep_ticket_on_noscript: bool,
    ) -> Result<(), FastTicket> {
        let Some(parcel) = self.caller.as_mut().and_then(Caller::parcel_mut) else {
            return Err(ticket);
        };
        parcel.fast_ticket = Some(ticket);
        parcel.read_batch_hint = read_batch_hint.and_then(NonZeroUsize::new);
        parcel.keep_ticket_on_noscript = keep_ticket_on_noscript;
        Ok(())
    }

    /// Entering the actor path closes the direct path first, then moves the
    /// ticket carried by the definitely unclaimed request into the queued Call
    /// so barriers wait until the original sequence number is inserted.
    pub(crate) fn take_fast_ticket(&mut self) -> Option<FastTicket> {
        let parcel = self.caller.as_mut().and_then(Caller::parcel_mut)?;
        parcel.read_batch_hint = None;
        parcel.fast_ticket.take()
    }

    /// Where all of its commands may run, by their names in any case.
    ///
    /// A command this crate does not know counts as [`Place::Shared`].  The
    /// tests compare the names here with what a Redis says of itself.
    #[must_use]
    pub fn place(&self) -> Place {
        if !self.look {
            return self.place;
        }
        let parcel = self
            .caller
            .as_ref()
            .and_then(|caller| caller.parcel.as_deref());
        let Some(parcel) = parcel else {
            return Place::Refused;
        };
        if self.short_get {
            let earlier = Values::new(&parcel.bytes[..self.head], parcel.commands - 1);
            let mut place = self.place;
            for command in earlier {
                if let Value::Array(words) = command {
                    let words = words.filter_map(|word| match word {
                        Value::Bulk(word) => Some(word),
                        _ => None,
                    });
                    place = place.combine(place_of(words));
                }
            }
            return place;
        }
        let arguments = self.head + HEAD + self.head_digits - 1;
        if parcel.commands == 1 {
            return place_of(Arguments(&parcel.bytes[arguments..]));
        }
        let earlier = Values::new(&parcel.bytes[..self.head], parcel.commands - 1);
        let mut place = place_of(Arguments(&parcel.bytes[arguments..]));
        for command in earlier {
            if let Value::Array(words) = command {
                let words = words.filter_map(|word| match word {
                    Value::Bulk(word) => Some(word),
                    _ => None,
                });
                place = place.combine(place_of(words));
            }
        }
        place
    }
}

/// The bulk strings of one command that this module wrote.
struct Arguments<'a>(&'a [u8]);

impl<'a> Iterator for Arguments<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<Self::Item> {
        let mut values = Values::new(self.0, 1);
        let Some(Value::Bulk(argument)) = values.next() else {
            return None;
        };
        self.0 = &self.0[digits(argument.len()) + argument.len() + 5..];
        Some(argument)
    }
}

impl Drop for Request {
    fn drop(&mut self) {
        if let Some(caller) = self.caller.take() {
            caller.keep();
        }
    }
}

impl std::fmt::Debug for Request {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let parcel = self
            .caller
            .as_ref()
            .and_then(|caller| caller.parcel.as_deref());
        formatter
            .debug_struct("Request")
            .field("commands", &parcel.map_or(0, |parcel| parcel.commands))
            .field("bytes", &parcel.map_or(0, |parcel| parcel.bytes.len()))
            .finish()
    }
}

#[inline(always)]
fn write_short_len(frame: &mut [u8], at: &mut usize, length: usize) {
    if length < 10 {
        frame[*at] = b'0' + length as u8;
        *at += 1;
    } else {
        let pair = length * 2;
        frame[*at..*at + 2].copy_from_slice(&DEC2[pair..pair + 2]);
        *at += 2;
    }
}

#[inline]
fn command_frame<const N: usize>(frame: &mut [u8; N], name: &[u8]) -> usize {
    let mut at = 0;
    frame[at..at + 4].copy_from_slice(b"*0\r\n");
    at += 4;
    frame[at] = b'$';
    at += 1;
    write_short_len(frame, &mut at, name.len());
    frame[at..at + 2].copy_from_slice(b"\r\n");
    at += 2;
    frame[at..at + name.len()].copy_from_slice(name);
    at += name.len();
    frame[at..at + 2].copy_from_slice(b"\r\n");
    at + 2
}

#[inline]
fn write_begin(bytes: &mut Vec<u8>, name: &[u8]) {
    if name.len() <= 25 {
        let mut frame = [0; 36];
        let end = command_frame(&mut frame, name);
        widen(bytes, end);
        bytes.extend_from_slice(&frame[..end]);
    } else if name.len() <= 80 {
        let mut frame = [0; 92];
        let end = command_frame(&mut frame, name);
        widen(bytes, end);
        bytes.extend_from_slice(&frame[..end]);
    } else {
        widen(bytes, HEAD + name.len() + digits(name.len()) + 5);
        bytes.extend_from_slice(b"*0\r\n");
        write_argument(bytes, name);
    }
}

/// `*2\r\n$3\r\nGET\r\n$<len>\r\n<key>\r\n` for a key shorter than 100 bytes.
#[inline(always)]
fn write_short_get(bytes: &mut Vec<u8>, key: &[u8]) {
    let length = key.len();
    if length >= 100 {
        bytes.extend_from_slice(b"*2\r\n$3\r\nGET\r\n");
        write_argument(bytes, key);
        return;
    }
    let needed = length + 20;
    if bytes.capacity() - bytes.len() < needed {
        reserve_cold(bytes, needed);
    }
    if length < 10 {
        let header = [
            b'*',
            b'2',
            b'\r',
            b'\n',
            b'$',
            b'3',
            b'\r',
            b'\n',
            b'G',
            b'E',
            b'T',
            b'\r',
            b'\n',
            b'$',
            b'0' + length as u8,
            b'\r',
            b'\n',
        ];
        bytes.extend_from_slice(&header);
    } else {
        let pair = length * 2;
        let header = [
            b'*',
            b'2',
            b'\r',
            b'\n',
            b'$',
            b'3',
            b'\r',
            b'\n',
            b'G',
            b'E',
            b'T',
            b'\r',
            b'\n',
            b'$',
            DEC2[pair],
            DEC2[pair + 1],
            b'\r',
            b'\n',
        ];
        bytes.extend_from_slice(&header);
    }
    extend_short_crlf(bytes, key);
}

/// The key of a short `GET` frame, if `bytes` is exactly that command.
pub(crate) fn short_get_key(bytes: &[u8]) -> Option<&[u8]> {
    let rest = bytes.strip_prefix(b"*2\r\n$3\r\nGET\r\n$")?;
    let (len, rest) = match rest {
        [a, b'\r', b'\n', rest @ ..] if a.is_ascii_digit() => (usize::from(a - b'0'), rest),
        [a, b, b'\r', b'\n', rest @ ..] if a.is_ascii_digit() && b.is_ascii_digit() => {
            (usize::from(a - b'0') * 10 + usize::from(b - b'0'), rest)
        }
        _ => return None,
    };
    if len >= 100 {
        return None;
    }
    let key = rest.get(..len)?;
    (rest.get(len..) == Some(b"\r\n")).then_some(key)
}

/// Tile a run of equal-width short `GET`s into `out`. Returns false if the
/// frames are not a uniform run, in which case `out` is left unchanged.
#[cfg(test)]
pub(crate) fn tile_short_gets<'a>(
    frames: impl IntoIterator<Item = &'a [u8]>,
    out: &mut Vec<u8>,
) -> bool {
    let mut frames = frames.into_iter();
    let Some(first) = frames.next() else {
        return false;
    };
    let Some(key) = short_get_key(first) else {
        return false;
    };
    let width = key.len();
    let start = out.len();
    out.extend_from_slice(first);
    let stride = first.len();
    for frame in frames {
        let Some(next) = short_get_key(frame) else {
            out.truncate(start);
            return false;
        };
        if next.len() != width {
            out.truncate(start);
            return false;
        }
        let from = out.len();
        out.extend_from_slice(frame);
        let key_at = from + stride - 2 - width;
        out[key_at..key_at + width].copy_from_slice(next);
    }
    true
}

/// Redis's answer to a [`Request`], read where it lies.
pub struct Reply {
    caller: Option<Caller>,
    hold: Option<crate::pipeline::Held>,
    retained: Option<crate::diagnostics::Retained>,
    owner_retained: Option<crate::diagnostics::Retained>,
}

impl Reply {
    pub(crate) fn new(mut caller: Caller) -> Self {
        caller.fit();
        Self {
            caller: Some(caller),
            hold: None,
            retained: None,
            owner_retained: None,
        }
    }

    #[allow(dead_code)]
    pub(crate) fn with_hold(mut caller: Caller, mut hold: crate::pipeline::Held) -> Self {
        caller.fit();
        let bytes = caller
            .parcel
            .as_deref()
            .map_or(0, |parcel| parcel.bytes.len());
        hold.charge(bytes);
        Self {
            caller: Some(caller),
            hold: Some(hold),
            retained: None,
            owner_retained: None,
        }
    }

    pub(crate) fn with_hold_and_diagnostics(
        caller: Caller,
        hold: crate::pipeline::Held,
        _diagnostics: std::sync::Arc<crate::diagnostics::Inner>,
    ) -> Self {
        Self::with_hold(caller, hold)
    }

    pub(crate) fn track_owner(&mut self, diagnostics: std::sync::Arc<crate::diagnostics::Inner>) {
        if self.owner_retained.is_none() {
            self.owner_retained = Some(crate::diagnostics::Retained::new(diagnostics));
        }
    }

    /// Wire bytes of the retained answer, including RESP framing.
    #[must_use]
    pub fn wire_len(&self) -> usize {
        self.caller
            .as_ref()
            .and_then(|caller| caller.parcel.as_deref())
            .map_or(0, |parcel| parcel.bytes.len())
    }

    pub(crate) fn wire_bytes(&self) -> &[u8] {
        self.caller
            .as_ref()
            .and_then(|caller| caller.parcel.as_deref())
            .map_or(&[], |parcel| parcel.bytes.as_slice())
    }

    pub(crate) fn from_wire_held(
        bytes: &[u8],
        commands: usize,
        hold: crate::pipeline::Held,
        diagnostics: std::sync::Arc<crate::diagnostics::Inner>,
    ) -> Self {
        let mut caller = Caller::take();
        if let Some(parcel) = caller.parcel_mut() {
            if parcel.bytes.capacity() < bytes.len() {
                if let Some(large) = crate::recycle::take_large(bytes.len()) {
                    let previous = std::mem::replace(&mut parcel.bytes, large);
                    crate::recycle::keep_large(previous);
                } else {
                    parcel.bytes.reserve_exact(bytes.len());
                }
            }
            parcel.bytes.clear();
            parcel.bytes.extend_from_slice(bytes);
            parcel.commands = commands;
            parcel.outcome = Ok(());
        }
        Self::with_hold_and_diagnostics(caller, hold, diagnostics)
    }

    #[allow(dead_code)]
    pub(crate) fn held(
        caller: Caller,
        diagnostics: std::sync::Arc<crate::diagnostics::Inner>,
    ) -> Self {
        let mut reply = Self::new(caller);
        reply.retained = Some(crate::diagnostics::Retained::new(diagnostics));
        reply
    }

    /// The answer to the only command, or to the first of several.
    #[must_use]
    pub fn value(&self) -> Value<'_> {
        self.values().next().unwrap_or(Value::Null)
    }

    /// The answer to each command, in order.  An error of one of them is its
    /// own, and the others stand.
    #[must_use]
    pub fn values(&self) -> Values<'_> {
        self.caller
            .as_ref()
            .and_then(|caller| caller.parcel.as_deref())
            .map_or(Values::new(&[], 0), |parcel| {
                Values::new(&parcel.bytes, parcel.commands)
            })
    }
}

impl Drop for Reply {
    fn drop(&mut self) {
        if let Some(caller) = self.caller.take() {
            caller.keep();
        }
        drop(self.owner_retained.take());
        drop(self.retained.take());
        drop(self.hold.take());
    }
}

impl std::fmt::Debug for Reply {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.values().fmt(formatter)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_returned_parcel_never_owns_its_channel() {
        for cancel_first in [false, true] {
            let mut caller = Caller::new();
            let mut parcel = caller.hand_over(Instant::now()).unwrap();
            parcel.bytes = vec![0; KEPT_BUFFER];
            let retained = Arc::downgrade(&parcel.sent);
            if cancel_first {
                drop(caller);
                assert!(parcel.abandoned());
                parcel.go_back(Ok(()));
            } else {
                parcel.go_back(Ok(()));
                // A late publication must be collectible even if the caller
                // already dropped its home.
                assert_eq!(caller.home_count(), 1);
                drop(caller);
            }
            assert!(retained.upgrade().is_none());
        }
    }

    #[test]
    fn a_returned_or_refused_parcel_can_reuse_the_same_channel() {
        use std::{
            pin::pin,
            task::{Context, Poll, Waker},
        };

        let mut caller = Caller::new();
        let address = std::ptr::from_ref(caller.parcel.as_deref().unwrap());
        for round in 0..3 {
            let mut parcel = caller.hand_over(Instant::now()).unwrap();
            parcel.commands = round;
            if round == 1 {
                caller.put_back(parcel);
            } else {
                parcel.go_back(Ok(()));
                let result = pin!(caller.come_back()).poll(&mut Context::from_waker(Waker::noop()));
                assert!(matches!(result, Poll::Ready(Some(p)) if p.commands == round));
            }
            assert_eq!(
                std::ptr::from_ref(caller.parcel.as_deref().unwrap()),
                address
            );
            assert_eq!(caller.home_count(), 1);
            assert!(caller.home_empty());
        }
    }

    fn frame(request: Request) -> Vec<u8> {
        let mut caller = request.close().unwrap();
        let frame = caller.parcel_mut().unwrap().bytes.clone();
        caller.keep();
        frame
    }

    /// The plain way to write a command, to compare with.
    fn plain(words: &[&[u8]]) -> Vec<u8> {
        let mut frame = format!("*{}\r\n", words.len()).into_bytes();
        for word in words {
            frame.extend_from_slice(format!("${}\r\n", word.len()).as_bytes());
            frame.extend_from_slice(word);
            frame.extend_from_slice(b"\r\n");
        }
        frame
    }

    #[test]
    fn copy_short_matches_slice_copy_at_chunk_boundaries() {
        for length in (0usize..=66).chain([128]) {
            let source: Vec<_> = (0..length).map(|index| (index * 37) as u8).collect();
            let mut actual = vec![0xa5; length];
            copy_short(&mut actual, &source);
            assert_eq!(actual, source, "copy_short length={length}");
        }
    }

    #[test]
    fn extend_short_matches_slice_extend_at_chunk_boundaries() {
        for length in (0usize..=66).chain([128]) {
            let source: Vec<_> = (0..length).map(|index| (index * 37) as u8).collect();
            let mut actual = b"prefix".to_vec();
            let mut expected = actual.clone();
            expected.extend_from_slice(&source);
            extend_short(&mut actual, &source);
            assert_eq!(actual, expected, "extend_short length={length}");
        }
    }

    #[test]
    fn extend_short_crlf_matches_bulk_string_tail_at_chunk_boundaries() {
        for length in (0usize..=66).chain([128]) {
            let source: Vec<_> = (0..length).map(|index| (index * 37) as u8).collect();
            let mut actual = b"prefix".to_vec();
            let mut expected = actual.clone();
            expected.extend_from_slice(&source);
            expected.extend_from_slice(b"\r\n");
            extend_short_crlf(&mut actual, &source);
            assert_eq!(actual, expected, "extend_short_crlf length={length}");
        }
    }

    struct LyingSizeHint<I> {
        inner: I,
        lower: usize,
        upper: Option<usize>,
    }

    impl<I: Iterator> Iterator for LyingSizeHint<I> {
        type Item = I::Item;

        fn next(&mut self) -> Option<Self::Item> {
            self.inner.next()
        }

        fn size_hint(&self) -> (usize, Option<usize>) {
            (self.lower, self.upper)
        }
    }

    #[test]
    fn args_finish_repairs_over_and_underreported_size_hints() {
        for (lower, actual) in [
            (15, vec![b"a".as_slice(), b"bc", b""]),
            (120, vec![b"only".as_slice()]),
        ] {
            let expected = plain(
                &std::iter::once(b"MGET".as_slice())
                    .chain(actual.iter().copied())
                    .collect::<Vec<_>>(),
            );
            let request = Request::new("MGET").args(LyingSizeHint {
                inner: actual.into_iter(),
                lower,
                upper: Some(lower),
            });
            assert_eq!(frame(request), expected, "lower={lower}");
        }

        let actual: Vec<_> = (0..15).map(|n| vec![b'a' + n, b'!']).collect();
        let words: Vec<_> = std::iter::once(b"MGET".as_slice())
            .chain(actual.iter().map(Vec::as_slice))
            .collect();
        let request = Request::new("MGET").args(LyingSizeHint {
            inner: actual.iter(),
            lower: 0,
            upper: Some(0),
        });
        assert_eq!(frame(request), plain(&words));
    }

    #[test]
    fn short_get_frames_cover_digit_and_stack_boundaries() {
        for length in [0, 9, 10, 27, 28, 43, 44, 99, 100] {
            let key = vec![b'k'; length];
            let expected = plain(&[b"GET", &key]);
            let mut short = Vec::new();
            write_short_get(&mut short, &key);
            assert_eq!(short, expected, "write_short_get length={length}");
            assert_eq!(frame(Request::new("GET").arg(&key)), expected);
        }
    }

    #[test]
    fn args_stage_short_fields_across_flushes_and_large_fields() {
        let mut arguments: Vec<_> = (0..72)
            .map(|index| vec![b'a' + (index % 26) as u8; 1 + index % 29])
            .collect();
        arguments.insert(17, vec![b's'; 240]);
        arguments.insert(39, vec![b'l'; 241]);
        arguments.push(vec![b'z'; 100]);
        let words: Vec<_> = std::iter::once(b"MGET".as_slice())
            .chain(arguments.iter().map(Vec::as_slice))
            .collect();
        assert_eq!(
            frame(Request::new("MGET").args(arguments.iter())),
            plain(&words)
        );
    }

    #[test]
    fn a_frame_is_an_array_of_bulk_strings() {
        assert_eq!(frame(Request::new("PING")), b"*1\r\n$4\r\nPING\r\n");
        let request = Request::new("SET").arg(b"\0\r\n\xff").arg("").number(-7);
        assert_eq!(frame(request), plain(&[b"SET", b"\0\r\n\xff", b"", b"-7"]));
        assert_eq!(
            frame(Request::new("GET").arg("key").arg(b"\0\r\n")),
            plain(&[b"GET", b"key", b"\0\r\n"])
        );
        for length in [0, 1, 9, 10, 11, 99, 100, 16_384, 99_999, 100_000] {
            let word = vec![b'x'; length];
            assert_eq!(
                frame(Request::new("GET").arg(&word)),
                plain(&[b"GET", &word])
            );
            if length < 100 {
                assert_eq!(
                    short_get_key(&plain(&[b"GET", &word])),
                    Some(word.as_slice())
                );
            }
        }
        let tiled = {
            let mut out = Vec::new();
            let frames = [plain(&[b"GET", b"aa"]), plain(&[b"GET", b"bb"])];
            assert!(tile_short_gets(frames.iter().map(Vec::as_slice), &mut out));
            out
        };
        assert_eq!(
            tiled,
            [plain(&[b"GET", b"aa"]), plain(&[b"GET", b"bb"])].concat()
        );
        for number in [i64::MIN, -1, 0, 9, 10, i64::MAX] {
            assert_eq!(
                frame(Request::new("X").number(number)),
                plain(&[b"X", number.to_string().as_bytes()])
            );
        }
    }

    #[test]
    fn several_commands_are_one_piece_with_each_its_count() {
        for count in [0, 7, 8, 9, 98, 99, 998, 999] {
            let many = vec![b"k".as_slice(); count];
            let words: Vec<_> = [b"MGET".as_slice()]
                .into_iter()
                .chain(many.clone())
                .collect();
            let request = Request::new("MGET")
                .args(&many)
                .and("PING")
                .and("MGET")
                .args(&many);
            assert_eq!(
                frame(request),
                [plain(&words), plain(&[b"PING"]), plain(&words)].concat()
            );
        }
    }

    #[test]
    fn measuring_and_duplicating_a_wide_request_preserves_its_arity() {
        let words = [
            b"XREAD".as_slice(),
            b"COUNT",
            b"10",
            b"BLOCK",
            b"0",
            b"STREAMS",
            b"a",
            b"b",
            b"c",
            b"0",
            b"0",
            b"0",
        ];
        let expected = plain(&words);
        let mut request = Request::new("XREAD").args(&words[1..]);
        assert_eq!(request.encoded_len(), expected.len());
        assert_eq!(request.encoded_len(), expected.len());
        assert_eq!(request.place(), Place::Leased);
        assert_eq!(frame(request.duplicate().unwrap()), expected);
        assert_eq!(frame(request), expected);
    }

    #[test]
    fn a_measured_count_can_grow_and_precede_another_command() {
        let mut request = Request::new("MGET");
        let mut words = vec![b"MGET".as_slice()];
        for count in [8, 1, 89, 1] {
            words.extend(std::iter::repeat_n(b"k".as_slice(), count));
            request = request.args(std::iter::repeat_n(b"k", count));
            assert_eq!(request.encoded_len(), plain(&words).len());
        }
        assert_eq!(
            frame(request.and("PING")),
            [plain(&words), plain(&[b"PING"])].concat()
        );
    }

    #[test]
    fn wide_argument_counts_survive_sizing_and_copying() {
        for count in [8, 9, 10, 98, 99, 100] {
            let many = vec![b"k".as_slice(); count];
            let mut request = Request::new("MGET").args(&many);
            let words: Vec<_> = std::iter::once(b"MGET".as_slice())
                .chain(many.iter().copied())
                .collect();
            let expected = plain(&words);
            assert_eq!(request.encoded_len(), expected.len());
            let mut copy = request.duplicate().unwrap();
            assert_eq!(copy.encoded_len(), expected.len());
            let mut prefix = Request::new("PING");
            assert!(prefix.append_request(&mut copy));
            assert_eq!(
                frame(prefix),
                [plain(&[b"PING"]), expected.clone()].concat()
            );
            assert_eq!(frame(request), expected);
        }

        let mut blocking =
            Request::new("XREAD").args(["BLOCK", "0", "STREAMS", "a", "b", "c", "0", "0", "0"]);
        assert_eq!(blocking.place(), Place::Leased);
        blocking.encoded_len();
        assert_eq!(blocking.place(), Place::Leased);
        let mut prefix = Request::new("PING");
        assert!(prefix.append_request(&mut blocking));
        assert_eq!(prefix.place(), Place::Leased);
    }

    fn stream_placement(command: &str, expected: Place) {
        let mut words = command.split_ascii_whitespace();
        let name = words.next().unwrap();
        let args: Vec<_> = words.collect();
        assert_eq!(
            Request::new(name).args(&args).place(),
            expected,
            "{command}"
        );
        let prefixed = Request::new("GET").arg("k").and(name).args(&args);
        assert_eq!(prefixed.place(), expected, "last: {command}");
        assert_eq!(prefixed.and("PING").place(), expected, "middle: {command}");
    }

    #[test]
    fn xreadgroup_streams_operand_does_not_hide_block() {
        for command in [
            "XREADGROUP GROUP STREAMS c BLOCK 0 STREAMS s >",
            "xReadGroup gRoUp g streams COUNT 1 bLoCk 2 NOACK STREAMS s >",
            "XREADGROUP COUNT 1 GROUP streams streams BLOCK 0 STREAMS block >",
        ] {
            stream_placement(command, Place::Leased);
        }
    }

    #[test]
    fn xreadgroup_block_operand_does_not_require_a_lease() {
        for command in [
            "XREADGROUP GROUP g BLOCK STREAMS s >",
            "XREADGROUP GROUP BLOCK c COUNT 1 NOACK STREAMS s >",
            "xreadgroup group bLoCk block streams block streams > >",
        ] {
            stream_placement(command, Place::Shared);
        }
    }

    #[test]
    fn a_command_knows_its_place_in_any_case() {
        let request = |words: &[&str]| Request::new(words[0]).args(&words[1..]);
        for (words, expected) in [
            (&["get", "k"][..], Place::Shared),
            (&["EXEC"], Place::Leased),
            (&["blMoveM"], Place::Leased),
            (&["bzMove", "src", "dst", "MIN", "0"], Place::Leased),
            (&["mulTI"], Place::Leased),
            (&["monitor"], Place::Refused),
            (&["discard"], Place::Leased),
            (&["Quit"], Place::Refused),
            (&["reset"], Place::Refused),
            (&["sHuTdOwN"], Place::Refused),
            (&["SHUTDOWN", "ABORT"], Place::Refused),
            (&["SHUTDOWN", "NOSAVE", "NOW", "FORCE"], Place::Refused),
            (&["ssubscribe", "x"], Place::Refused),
            (&["PSYNC", "?", "-1"], Place::Refused),
            (&["REPLCONF", "capa", "eof"], Place::Refused),
            (&["sync"], Place::Refused),
            (&["set", "k", "v"], Place::Shared),
            (&["EVALSHA", "h", "0"], Place::Shared),
            (
                &["xRead", "COUNT", "1", "STREAMS", "block", "0"],
                Place::Shared,
            ),
            (&["xRead", "bLock", "0", "STREAMS", "s", "0"], Place::Leased),
            (
                &["XREADGROUP", "GROUP", "g", "c", "BLOCK", "0"],
                Place::Leased,
            ),
            (&["wait", "1", "0"], Place::Leased),
            (&["Watch", "k"], Place::Leased),
            (&["auth", "secret"], Place::Setup),
            (&["Select", "1"], Place::Setup),
            (&["CLIENT", "setname", "x"], Place::Setup),
            (&["client", "id"], Place::Shared),
            (&["CLIENT", "REPLY", "ON"], Place::Refused),
            (&["CLIENT", "REPLY", "OFF"], Place::Refused),
            (&["CLIENT", "REPLY", "SKIP"], Place::Refused),
            (&["client", "reply", "skip"], Place::Refused),
            (
                &["CLIENT", "TRACKING", "ON", "REDIRECT", "42"],
                Place::Refused,
            ),
            (&["CLIENT", "CACHING", "YES"], Place::Refused),
            (&["CLIENT", "NO-EVICT", "ON"], Place::Refused),
            (&["CLIENT", "NO-TOUCH", "ON"], Place::Refused),
            (&["CLIENT", "CAPA", "redirect"], Place::Refused),
            (&["CLIENT", "IMPORT-SOURCE", "ON"], Place::Refused),
            (&["CLIENT", "IMPORT-SOURCE", "OFF"], Place::Refused),
            (&["CLIENT", "something-new"], Place::Refused),
            (&["CLIENT"], Place::Refused),
            (&["SCRIPT", "debug", "YES"], Place::Refused),
            (&["SCRIPT", "LOAD", "x"], Place::Shared),
            (&["subscribe", "x"], Place::Refused),
            (&["sunsubscribe", "x"], Place::Refused),
            (&["punsubscribe", "x"], Place::Refused),
            (&["HELLO", "3"], Place::Refused),
            (&["HELLO", "2"], Place::Setup),
            (&["hello", "2", "AUTH", "user", "password"], Place::Setup),
            (&["HELLO"], Place::Setup),
            (&["HELLO", ""], Place::Refused),
            (&["HELLO", "02"], Place::Refused),
            (&["HELLO", "AUTH", "user", "password"], Place::Refused),
            (&["a-longer-name-than-any"], Place::Shared),
            (&[""], Place::Shared),
        ] {
            assert_eq!(request(words).place(), expected, "{words:?}");
            let slow = place_of(words.iter().map(|word| word.as_bytes()));
            assert_eq!(slow, expected, "{words:?}");
            // Hidden between harmless ones it is still seen.
            let between = request(&["GET", "k"]).and(words[0]).args(&words[1..]);
            assert_eq!(between.place(), expected, "{words:?} last");
            assert_eq!(between.and("GET").arg("k").place(), expected, "{words:?}");
        }
    }

    #[test]
    fn a_kept_buffer_brings_nothing_along_and_is_not_large() {
        drop(Request::new("SET").arg("secret").arg(vec![b'x'; 1 << 20]));
        let mut caller = Caller::take();
        let parcel = caller.parcel_mut().unwrap();
        assert!(parcel.bytes.is_empty() && parcel.bytes.capacity() <= KEPT_BUFFER);
        caller.keep();
        assert_eq!(frame(Request::new("PING")), b"*1\r\n$4\r\nPING\r\n");
        let kept: Vec<_> = (0..KEPT * 2).map(|_| Request::new("PING")).collect();
        drop(kept);
        KEPT_HERE.with(|kept| assert_eq!(kept.borrow().callers.len(), KEPT));
        // A thread that needs fewer keeps fewer.
        for _ in 0..12 * LOOK_BACK {
            drop(Request::new("PING"));
        }
        KEPT_HERE.with(|kept| {
            let few = kept.borrow().callers.len();
            assert!((1..4).contains(&few), "{few}");
        });
        let large: Vec<_> = (0..20)
            .map(|_| Request::new("SET").arg(vec![b'x'; 100_000]))
            .collect();
        drop(large);
        KEPT_HERE.with(|kept| {
            let kept = kept.borrow();
            let room: usize = kept.callers.iter().map(Caller::room).sum();
            assert!(kept.bytes == room && room <= KEPT_BYTES, "{room}");
        });
    }

    #[test]
    fn a_small_answer_keeps_no_large_buffer() {
        let answer = |bytes: &[u8]| {
            let mut caller = Caller::take();
            let parcel = caller.parcel_mut().unwrap();
            parcel.bytes.extend_from_slice(bytes);
            parcel.commands = 1;
            Reply::new(caller)
        };
        let room = |reply: &Reply| reply.caller.as_ref().unwrap().room();
        let large = [b"$60000\r\n".as_slice(), &[b'v'; 60_000], b"\r\n"].concat();
        for others in [0, 1, 5] {
            // Its buffer is the next one to be used.
            let spare: Vec<_> = (0..others).map(|_| answer(b"+OK\r\n")).collect();
            let was_large = answer(&large);
            assert!(room(&was_large) > 60_000);
            drop(spare);
            drop(was_large);
            let held: Vec<_> = (0..8).map(|_| answer(b"+OK\r\n")).collect();
            for reply in &held {
                assert!(matches!(reply.value(), Value::Status(b"OK")));
                assert!(room(reply) <= LOOSE_BUFFER, "{}", room(reply));
            }
            KEPT_HERE.with(|kept| {
                let kept = kept.borrow();
                assert_eq!(kept.bytes, kept.callers.iter().map(Caller::room).sum());
            });
        }
    }

    #[test]
    fn debug_shows_no_argument() {
        let shown = format!("{:?}", Request::new("AUTH").arg("user").arg("hunter2"));
        assert!(
            !shown.contains("hunter2") && !shown.contains("user"),
            "{shown}"
        );
    }
}
