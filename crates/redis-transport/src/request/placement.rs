//! Pure command placement rules used while building and appending requests.

/// Where a command may run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Place {
    /// On any connection, beside the commands of others.
    Shared,
    /// On a connection its caller has alone: it blocks, or it belongs to a
    /// transaction or to the writes that went before it on that connection.
    Leased,
    /// Only while a connection is being set up. Afterwards it would change
    /// what the connection is for everybody who uses it later.
    Setup,
    /// Nowhere: it changes how replies come, which this crate relies on.
    Refused,
}

impl Place {
    /// The strongest placement required by either part of a pipeline.
    #[inline]
    pub(super) fn combine(self, other: Self) -> Self {
        self.max(other)
    }
}

/// Where a command may run whatever its arguments are. `None` if they matter.
#[inline]
pub(super) fn place_by_name(name: &[u8]) -> Option<Place> {
    // The most common ones need no more than this.
    let first = name.first().map_or(b'_', u8::to_ascii_lowercase);
    match (first, name.len()) {
        (b'e', 5..) | (b'f' | b'g' | b'i' | b'l' | b't' | b'z', _) => Some(Place::Shared),
        (b'h' | b'm', ..=4) | (b's', ..=3) => Some(Place::Shared),
        (b'c' | b'h' | b's' | b'x', 5..) => None,
        _ => Some(place_of(std::iter::once(name))),
    }
}

pub(super) fn place_of<'a>(mut arguments: impl Iterator<Item = &'a [u8]>) -> Place {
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
        b"XREAD" | b"XREADGROUP" => stream_read_place(arguments, short == b"XREADGROUP"),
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

#[inline]
fn stream_read_place<'a>(mut arguments: impl Iterator<Item = &'a [u8]>, group: bool) -> Place {
    while let Some(option) = arguments.next() {
        if option.eq_ignore_ascii_case(b"STREAMS") {
            break;
        }
        if option.eq_ignore_ascii_case(b"BLOCK") {
            return Place::Leased;
        }
        if group && option.eq_ignore_ascii_case(b"GROUP") {
            // Group and consumer are opaque, even when either is named
            // STREAMS or BLOCK. Other option values are numeric.
            let _ = arguments.nth(1);
        }
    }
    Place::Shared
}
