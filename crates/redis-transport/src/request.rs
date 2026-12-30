//! Commands, written as they go on the wire, and the parcel they travel in.
//!
//! One buffer takes a command to the connection and its answer back.  The
//! buffer, and the way back, are kept for the next command of the same
//! thread, so a command on a warm thread allocates nothing.

mod arity;

use arity::{digits, finish_count};
use std::{cell::RefCell, io::Write, sync::Arc};

use tokio::time::Instant;

use crate::{
    error::Error,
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
const FIRST_BUFFER: usize = 512;
/// A buffer with more room than this is not kept.
const KEPT_BUFFER: usize = 128 * 1024;
/// A buffer with more room than this does not stay with a much smaller answer,
/// which its caller may hold for long.
const LOOSE_BUFFER: usize = 8 * 1024;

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
    pub(crate) outcome: Result<(), Error>,
    /// Set in the step that hands the command to the connection.
    pub(crate) sent: Arc<Gone>,
    back: Option<Arc<Home>>,
}

impl Parcel {
    pub(crate) fn fresh(sent: Arc<Gone>) -> Self {
        Self {
            bytes: Vec::new(),
            commands: 0,
            deadline: Instant::now(),
            reply_limit: None,
            outcome: Ok(()),
            sent,
            back: None,
        }
    }

    pub(crate) fn detach(&mut self) {
        self.back = None;
    }

    /// Whether nobody waits for the answer any more.
    pub(crate) fn abandoned(&self) -> bool {
        self.back
            .as_ref()
            .is_none_or(|home| Arc::strong_count(home) == 1)
    }

    pub(crate) fn go_back(mut self: Box<Self>, outcome: Result<(), Error>) {
        self.outcome = outcome;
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
    sent: Arc<Gone>,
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

    fn give_up_buffer(&mut self) {
        if let Some(parcel) = self.parcel_mut() {
            parcel.bytes = Vec::new();
        }
    }

    fn room(&self) -> usize {
        let parcel = self.parcel.as_deref();
        parcel.map_or(0, |parcel| parcel.bytes.capacity())
    }

    fn new() -> Self {
        let home = Home::new();
        let sent = Arc::new(Gone::new());
        Self {
            parcel: Some(crate::recycle::take_parcel(Arc::clone(&sent))),
            home,
            sent,
        }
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
        self.sent.reset();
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
        self.sent = Arc::clone(&sent);
        parcel.sent = sent;
        Some(parcel)
    }

    /// Whether the command had left.  Only for a caller whose parcel is lost.
    pub(crate) fn had_left(&self) -> bool {
        self.sent.get()
    }

    pub(crate) fn withdraw(&self) -> bool {
        self.sent.withdraw()
    }

    pub(crate) fn was_withdrawn(&self) -> bool {
        self.sent.is_withdrawn()
    }

    pub(crate) fn put_back(&mut self, mut parcel: Box<Parcel>) {
        parcel.back = None;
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
        parcel.bytes.clear();
        if parcel.bytes.capacity() > KEPT_BUFFER {
            parcel.bytes = Vec::new();
        }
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

/// Where a command may run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Place {
    /// On any connection, beside the commands of others.
    Shared,
    /// On a connection its caller has alone: it blocks, or it belongs to a
    /// transaction or to the writes that went before it on that connection.
    Leased,
    /// Only while a connection is being set up.  Afterwards it would change
    /// what the connection is for everybody who uses it later.
    Setup,
    /// Nowhere: it changes how replies come, which this crate relies on.
    Refused,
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
        for argument in arguments {
            self.push(argument.as_ref());
        }
        self
    }

    /// The same command with a number added.
    #[must_use]
    pub fn number(self, number: i64) -> Self {
        // An i64 has at most twenty characters.
        let mut digits = [0; 20];
        let mut rest = digits.as_mut_slice();
        let _ = write!(rest, "{number}");
        let length = 20 - rest.len();
        self.arg(&digits[..length])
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
        if self.short_get {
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
        let other_place = other.place;
        let other_look = other.look;
        let other_commands = other_parcel.commands;
        let other_bytes = other_parcel.bytes.clone();
        let Some(dest) = self.caller.as_mut().and_then(Caller::parcel_mut) else {
            return false;
        };
        dest.bytes.extend_from_slice(&other_bytes);
        dest.commands = dest.commands.saturating_add(other_commands);
        self.place = self.place.max(other_place);
        self.look |= other_look;
        self.short_get = false;
        true
    }

    fn begin(&mut self, name: &str) {
        match place_by_name(name.as_bytes()) {
            Some(place) => self.place = self.place.max(place),
            None => self.look = true,
        }
        self.arguments = 0;
        self.head_digits = 1;
        self.short_get = name == "GET"
            && self
                .caller
                .as_ref()
                .and_then(|caller| caller.parcel.as_deref())
                .is_some_and(|parcel| parcel.bytes.is_empty());
        if self.short_get {
            self.arguments = 1;
            if let Some(parcel) = self.parcel() {
                parcel.commands = 1;
            }
            return;
        }
        let mut head = 0;
        if let Some(parcel) = self.parcel() {
            head = parcel.bytes.len();
            widen(&mut parcel.bytes, HEAD);
            parcel.bytes.extend_from_slice(b"*0\r\n");
            parcel.commands = if head == 0 { 1 } else { parcel.commands + 1 };
        }
        self.head = head;
        self.push(name.as_bytes());
    }

    fn push(&mut self, argument: &[u8]) {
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
            let key = self
                .parcel()
                .and_then(|parcel| short_get_key(&parcel.bytes))
                .map(<[u8]>::to_vec);
            if let Some(key) = key {
                self.rewrite_get(&key, Some(argument));
                return;
            }
        }
        self.arguments += 1;
        if let Some(parcel) = self.parcel() {
            // The head in one piece from its end to its start.
            let mut head = [0; 24];
            head[22] = b'\r';
            head[23] = b'\n';
            let mut at = 22;
            let mut rest = argument.len();
            loop {
                at -= 1;
                head[at] = b'0' + (rest % 10) as u8;
                rest /= 10;
                if rest == 0 {
                    break;
                }
            }
            at -= 1;
            head[at] = b'$';
            let bytes = &mut parcel.bytes;
            widen(bytes, argument.len() + 24 - at + 2);
            bytes.extend_from_slice(&head[at..]);
            bytes.extend_from_slice(argument);
            bytes.extend_from_slice(b"\r\n");
        }
    }

    fn rewrite_get(&mut self, key: &[u8], extra: Option<&[u8]>) {
        self.short_get = false;
        if let Some(parcel) = self.parcel() {
            parcel.bytes.clear();
            widen(&mut parcel.bytes, HEAD);
            parcel.bytes.extend_from_slice(b"*0\r\n");
            parcel.commands = 1;
        }
        self.head = 0;
        self.head_digits = 1;
        self.arguments = 0;
        self.push(b"GET");
        self.push(key);
        if let Some(extra) = extra {
            self.push(extra);
        }
    }

    /// Write the count of the last command where it belongs.
    fn finish(&mut self) {
        if self.short_get {
            if self.arguments < 2
                && let Some(parcel) = self.parcel()
            {
                parcel.bytes.clear();
                parcel.bytes.extend_from_slice(b"*1\r\n$3\r\nGET\r\n");
            }
            self.short_get = false;
            return;
        }
        let (head, arguments, width) = (self.head, self.arguments, self.head_digits);
        if let Some(parcel) = self.parcel() {
            self.head_digits = finish_count(&mut parcel.bytes, head, width, arguments);
        }
    }

    /// The whole request, ready to go.
    pub(crate) fn close(mut self) -> Option<Caller> {
        self.finish();
        self.caller.take()
    }

    /// Where all of its commands may run, by their names in any case.
    ///
    /// A command this crate does not know counts as [`Place::Shared`].  The
    /// tests compare the names here with what a Redis says of itself.
    #[must_use]
    pub fn place(&self) -> Place {
        if self.short_get {
            return Place::Shared;
        }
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
                place = place.max(place_of(words));
            }
        }
        place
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

/// The bulk strings of one command that this module wrote.
struct Arguments<'a>(&'a [u8]);

impl<'a> Iterator for Arguments<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<&'a [u8]> {
        let mut values = Values::new(self.0, 1);
        let Some(Value::Bulk(argument)) = values.next() else {
            return None;
        };
        self.0 = &self.0[digits(argument.len()) + argument.len() + 5..];
        Some(argument)
    }
}

/// Where a command may run whatever its arguments are.  `None` if they matter.
#[inline]
fn place_by_name(name: &[u8]) -> Option<Place> {
    // The most common ones need no more than this.
    let first = name.first().map_or(b'_', u8::to_ascii_lowercase);
    match (first, name.len()) {
        (b'e', 5..) | (b'f' | b'g' | b'i' | b'l' | b't' | b'z', _) => Some(Place::Shared),
        (b'h' | b'm', ..=4) | (b's', ..=3) => Some(Place::Shared),
        (b'c' | b'h' | b's' | b'x', 5..) => None,
        _ => Some(place_of(std::iter::once(name))),
    }
}

fn place_of<'a>(mut arguments: impl Iterator<Item = &'a [u8]>) -> Place {
    let Some(name) = arguments.next() else {
        return Place::Refused;
    };
    let mut upper = [0; 12];
    let Some(short) = upper.get_mut(..name.len()) else {
        // The longest names below have 12 letters.
        return Place::Shared;
    };
    short.copy_from_slice(name);
    short.make_ascii_uppercase();
    let next_is = |arguments: &mut dyn Iterator<Item = &'a [u8]>, words: &[&str]| {
        let next = arguments.next().unwrap_or_default();
        words
            .iter()
            .any(|word| next.eq_ignore_ascii_case(word.as_bytes()))
    };
    match &*short {
        b"BLMOVE" | b"BLMOVEM" | b"BLMPOP" | b"BLPOP" | b"BRPOP" | b"BRPOPLPUSH" | b"BZMPOP"
        | b"BZMOVE" | b"BZPOPMAX" | b"BZPOPMIN" | b"DISCARD" | b"EXEC" | b"MULTI" | b"UNWATCH"
        | b"WAIT" | b"WAITAOF" | b"WATCH" => Place::Leased,
        b"XREAD" | b"XREADGROUP" => {
            while let Some(option) = arguments.next() {
                if option.eq_ignore_ascii_case(b"STREAMS") {
                    break;
                }
                if option.eq_ignore_ascii_case(b"BLOCK") {
                    return Place::Leased;
                }
                if short == b"XREADGROUP" && option.eq_ignore_ascii_case(b"GROUP") {
                    // Group and consumer are opaque, even when either is
                    // named STREAMS or BLOCK. Other option values are numeric.
                    let _ = arguments.nth(1);
                }
            }
            Place::Shared
        }
        b"AUTH" | b"SELECT" => Place::Setup,
        b"HELLO" => {
            if crate::mode_contract::hello_keeps_resp2(arguments.next()) {
                Place::Setup
            } else {
                Place::Refused
            }
        }
        b"ASKING" | b"MONITOR" | b"PSUBSCRIBE" | b"PSYNC" | b"PUNSUBSCRIBE" | b"QUIT"
        | b"READONLY" | b"READWRITE" | b"REPLCONF" | b"RESET" | b"SHUTDOWN" | b"SSUBSCRIBE"
        | b"SUBSCRIBE" | b"SUNSUBSCRIBE" | b"SYNC" | b"UNSUBSCRIBE" => Place::Refused,
        b"SCRIPT" if next_is(&mut arguments, &["DEBUG"]) => Place::Refused,
        b"CLIENT" => {
            let part = arguments.next().unwrap_or_default();
            let is = |words: &[&str]| {
                words
                    .iter()
                    .any(|word| part.eq_ignore_ascii_case(word.as_bytes()))
            };
            // What says something, or acts on another connection.
            if is(&[
                "GETNAME",
                "GETREDIR",
                "HELP",
                "ID",
                "INFO",
                "KILL",
                "LIST",
                "PAUSE",
                "TRACKINGINFO",
                "UNBLOCK",
                "UNPAUSE",
            ]) {
                Place::Shared
            } else if is(&["SETINFO", "SETNAME"]) {
                Place::Setup
            } else {
                // Persistent and reply-shaping modes use caller-owned APIs.
                Place::Refused
            }
        }
        _ => Place::Shared,
    }
}

/// `*2\r\n$3\r\nGET\r\n$<len>\r\n<key>\r\n` for a key shorter than 100 bytes.
fn write_short_get(bytes: &mut Vec<u8>, key: &[u8]) {
    bytes.clear();
    let extra = usize::from(key.len() >= 10);
    bytes.reserve(19 + key.len() + extra);
    bytes.extend_from_slice(b"*2\r\n$3\r\nGET\r\n$");
    if key.len() >= 10 {
        bytes.push(b'0' + (key.len() / 10) as u8);
    }
    bytes.push(b'0' + (key.len() % 10) as u8);
    bytes.extend_from_slice(b"\r\n");
    bytes.extend_from_slice(key);
    bytes.extend_from_slice(b"\r\n");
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
        diagnostics: std::sync::Arc<crate::diagnostics::Inner>,
    ) -> Self {
        let mut reply = Self::with_hold(caller, hold);
        reply.retained = Some(crate::diagnostics::Retained::new(diagnostics));
        reply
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
        bytes: Vec<u8>,
        commands: usize,
        hold: crate::pipeline::Held,
        diagnostics: std::sync::Arc<crate::diagnostics::Inner>,
    ) -> Self {
        let mut caller = Caller::take();
        if let Some(parcel) = caller.parcel_mut() {
            parcel.bytes = bytes;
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
