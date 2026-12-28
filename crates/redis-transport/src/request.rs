//! Commands, written as they go on the wire, and the parcel they travel in.
//!
//! One buffer takes a command to the connection and its answer back.  The
//! buffer, and the way back, are kept for the next command of the same
//! thread, so a command on a warm thread allocates nothing.

use std::{cell::RefCell, io::Write, sync::Arc};

use tokio::{
    sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel},
    time::Instant,
};

use crate::{
    error::Error,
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

/// None if the task lost the parcel before returning it.
type Answer = Option<Box<Parcel>>;

/// What goes to the connection's task and comes back.
pub(crate) struct Parcel {
    /// The command, and on the way back Redis's answer.
    pub(crate) bytes: Vec<u8>,
    pub(crate) commands: usize,
    pub(crate) deadline: Instant,
    pub(crate) outcome: Result<(), Error>,
    /// Set in the step that hands the command to the connection.
    pub(crate) sent: Arc<Gone>,
    back: Option<UnboundedSender<Answer>>,
}

impl Parcel {
    /// Whether nobody waits for the answer any more.
    pub(crate) fn abandoned(&self) -> bool {
        self.back.as_ref().is_none_or(UnboundedSender::is_closed)
    }

    pub(crate) fn go_back(mut self: Box<Self>, outcome: Result<(), Error>) {
        self.outcome = outcome;
        // Never queue a sender inside its own channel. If cancellation
        // closes the receiver during publication, dropping this sender
        // releases even a reply that became visible after receiver drop.
        if let Some(back) = self.back.take() {
            let _ = back.send(Some(self));
        }
    }
}

impl Drop for Parcel {
    fn drop(&mut self) {
        // The caller keeps its sender for reuse, so signal a lost parcel
        // explicitly. Only an outstanding shared command has a sender.
        if let Some(back) = self.back.take() {
            let _ = back.send(None);
        }
    }
}

/// A caller's side: its parcel when that is here, and where it comes back.
pub(crate) struct Caller {
    parcel: Option<Box<Parcel>>,
    answers: UnboundedReceiver<Answer>,
    back: UnboundedSender<Answer>,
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
        let (back, answers) = unbounded_channel();
        let sent = Arc::new(Gone::new());
        Self {
            parcel: Some(Box::new(Parcel {
                bytes: Vec::new(),
                commands: 0,
                deadline: Instant::now(),
                outcome: Ok(()),
                sent: Arc::clone(&sent),
                back: None,
            })),
            answers,
            back,
            sent,
        }
    }

    /// Give the parcel away and wait until it comes back.  `None` if whoever
    /// had it is gone.
    pub(crate) async fn come_back(&mut self) -> Option<&mut Parcel> {
        let parcel = self.answers.recv().await??;
        Some(self.parcel.insert(parcel))
    }

    pub(crate) fn hand_over(&mut self, deadline: Instant) -> Option<Box<Parcel>> {
        let mut parcel = self.parcel.take()?;
        parcel.deadline = deadline;
        parcel.back = Some(self.back.clone());
        self.sent.reset();
        Some(parcel)
    }

    /// Whether the command had left.  Only for a caller whose parcel is lost.
    pub(crate) fn had_left(&self) -> bool {
        self.sent.get()
    }

    pub(crate) fn withdraw(&self) -> bool {
        self.sent.withdraw()
    }

    pub(crate) fn put_back(&mut self, mut parcel: Box<Parcel>) {
        parcel.back = None;
        self.parcel = Some(parcel);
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
    /// Where the last command begins, and its arguments so far.
    head: usize,
    arguments: usize,
    /// Where its commands may run by their names, and whether that takes a
    /// look at their arguments too.
    place: Place,
    look: bool,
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
            arguments: 0,
            place: Place::Shared,
            look: false,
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

    fn begin(&mut self, name: &str) {
        match place_by_name(name.as_bytes()) {
            Some(place) => self.place = self.place.max(place),
            None => self.look = true,
        }
        self.arguments = 0;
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

    /// Write the count of the last command where it belongs.
    fn finish(&mut self) {
        let (head, arguments) = (self.head, self.arguments);
        let Some(parcel) = self.parcel() else {
            return;
        };
        if arguments < 10 {
            // One digit, always there.
            parcel.bytes[head + 1] = b'0' + arguments as u8;
        } else {
            // Make room for the other digits.
            let more = digits(arguments) - 1;
            let end = parcel.bytes.len();
            parcel.bytes.resize(end + more, 0);
            parcel.bytes.copy_within(head + 2..end, head + 2 + more);
            let mut rest = arguments;
            for digit in parcel.bytes[head + 1..=head + 1 + more].iter_mut().rev() {
                *digit = b'0' + (rest % 10) as u8;
                rest /= 10;
            }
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
        if parcel.commands == 1 {
            // Its head is not written yet, and nothing after it needs it.
            return place_of(Arguments(&parcel.bytes[HEAD..]));
        }
        // The last one's count is not written yet either.
        let earlier = Values::new(&parcel.bytes[..self.head], parcel.commands - 1);
        let mut place = place_of(Arguments(&parcel.bytes[self.head + HEAD..]));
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
        (b'c' | b's' | b'x', 5..) => None,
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
        | b"BZPOPMAX" | b"BZPOPMIN" | b"DISCARD" | b"EXEC" | b"MULTI" | b"UNWATCH" | b"WAIT"
        | b"WAITAOF" | b"WATCH" => Place::Leased,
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
        b"ASKING" | b"HELLO" | b"MONITOR" | b"PSUBSCRIBE" | b"PSYNC" | b"PUNSUBSCRIBE"
        | b"QUIT" | b"READONLY" | b"READWRITE" | b"REPLCONF" | b"RESET" | b"SSUBSCRIBE"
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
                Place::Refused
            }
        }
        _ => Place::Shared,
    }
}

fn digits(number: usize) -> usize {
    number.checked_ilog10().unwrap_or(0) as usize + 1
}

/// Redis's answer to a [`Request`], read where it lies.
pub struct Reply {
    caller: Option<Caller>,
}

impl Reply {
    pub(crate) fn new(mut caller: Caller) -> Self {
        caller.fit();
        Self {
            caller: Some(caller),
        }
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
                // A late publication must be collectible even if Tokio
                // already made its final pass over the closed receiver.
                assert_eq!(caller.back.strong_count(), 1);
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
            assert_eq!(caller.back.strong_count(), 1);
            assert!(caller.answers.is_empty());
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
        for length in [0, 1, 9, 10, 11, 99, 100, 16_384, 99_999, 100_000] {
            let word = vec![b'x'; length];
            assert_eq!(
                frame(Request::new("GET").arg(&word)),
                plain(&[b"GET", &word])
            );
        }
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
            (&["mulTI"], Place::Leased),
            (&["monitor"], Place::Refused),
            (&["discard"], Place::Leased),
            (&["Quit"], Place::Refused),
            (&["reset"], Place::Refused),
            (&["ssubscribe", "x"], Place::Refused),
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
            (&["CLIENT", "REPLY", "OFF"], Place::Refused),
            (&["CLIENT", "something-new"], Place::Refused),
            (&["CLIENT"], Place::Refused),
            (&["SCRIPT", "debug", "YES"], Place::Refused),
            (&["SCRIPT", "LOAD", "x"], Place::Shared),
            (&["subscribe", "x"], Place::Refused),
            (&["sunsubscribe", "x"], Place::Refused),
            (&["punsubscribe", "x"], Place::Refused),
            (&["HELLO", "3"], Place::Refused),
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
