//! What an app shows a relay that has no place left: that the machine it asks
//! for let it in before (docs/sealed-crowds.md).
//!
//! The machine makes them, under a key that it shares with its relay.  One
//! says nothing about whose it is, and opens nothing at the machine.

use std::{
    fmt,
    time::{SystemTime, UNIX_EPOCH},
};

use aws_lc_rs::{
    constant_time::verify_slices_are_equal,
    hmac::{HMAC_SHA256, Key, Tag, sign},
    rand,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use zeroize::Zeroizing;

/// On the request for a sealed connection.
pub const TICKET_HEADER: &str = "x-sealed-ticket";
/// How many days one is good for, besides the day it was made.
pub const TICKET_DAYS: u16 = 30;
/// The bytes of one.
pub const TICKET_LEN: usize = 16;

const LABEL: &[u8] = b"agentuplink-sealed-ticket-0\0";
const MARK: &[u8] = b"agentuplink-sealed-ticket-mark-0\0";
const OF_APP: &[u8] = b"agentuplink-sealed-ticket-app-0\0";
const KEY: usize = 32;
/// The last day it is good, counted from 1970, and two random bytes.  A finer
/// time would tell the relay which connection it was given in.
const PLAIN: usize = 2 + 2;
/// And two that only the machine can tell from random ones, until it takes the
/// app's tickets back ([`Door::refused`]).
const HEAD: usize = PLAIN + 2;
/// The clocks of a machine and its relay may be this far apart.
const APART: u16 = 1;
const DAY: u64 = 24 * 60 * 60;

/// What a machine makes tickets with, and its relay checks them.  Another one
/// marks the tickets of one app, and the relay hears of that when the app is
/// removed.
#[derive(Clone, Eq, PartialEq)]
pub struct DoorKey(Zeroizing<[u8; KEY]>);

impl fmt::Debug for DoorKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("DoorKey(..)")
    }
}

fn random<const N: usize>() -> std::io::Result<[u8; N]> {
    let mut bytes = [0; N];
    rand::fill(&mut bytes).map_err(std::io::Error::other)?;
    Ok(bytes)
}

impl DoorKey {
    /// # Errors
    /// A system without random numbers.
    pub fn generate() -> std::io::Result<Self> {
        random().map(|key| Self(Zeroizing::new(key)))
    }

    #[must_use]
    pub fn encode(&self) -> Zeroizing<String> {
        Zeroizing::new(URL_SAFE_NO_PAD.encode(*self.0))
    }

    #[must_use]
    pub fn decode(text: &str) -> Option<Self> {
        let bytes = Zeroizing::new(URL_SAFE_NO_PAD.decode(text.trim()).ok()?);
        let key = bytes.as_slice().try_into().ok()?;
        Some(Self(Zeroizing::new(key)))
    }

    /// What marks the tickets of `app`, from a key that the relay never hears.
    #[must_use]
    pub fn mark_of(&self, app: &[u8]) -> Self {
        let mut mark = Zeroizing::new([0; KEY]);
        mark.copy_from_slice(self.mac(OF_APP, app).as_ref());
        Self(mark)
    }

    /// One more with this `mark`, that is good for `days` after today.
    ///
    /// # Errors
    /// A system without random numbers.
    pub fn ticket(&self, days: u16, mark: &Self) -> std::io::Result<[u8; TICKET_LEN]> {
        self.ticket_until(today().saturating_add(days), mark)
    }

    fn ticket_until(&self, day: u16, mark: &Self) -> std::io::Result<[u8; TICKET_LEN]> {
        let mut ticket = [0; TICKET_LEN];
        ticket[..2].copy_from_slice(&day.to_be_bytes());
        ticket[2..PLAIN].copy_from_slice(&random::<{ PLAIN - 2 }>()?);
        let marked = mark.mac(MARK, &ticket[..PLAIN]);
        ticket[PLAIN..HEAD].copy_from_slice(&marked.as_ref()[..HEAD - PLAIN]);
        let mac = self.mac(LABEL, &ticket[..HEAD]);
        ticket[HEAD..].copy_from_slice(&mac.as_ref()[..TICKET_LEN - HEAD]);
        Ok(ticket)
    }

    fn mac(&self, label: &[u8], text: &[u8]) -> Tag {
        let key = Key::new(HMAC_SHA256, &*self.0);
        sign(&key, &[label, text].concat())
    }

    fn made(&self, ticket: &Ticket) -> bool {
        let (head, mac) = ticket.0.split_at(HEAD);
        verify_slices_are_equal(&self.mac(LABEL, head).as_ref()[..mac.len()], mac).is_ok()
    }

    /// Or, once in 65,536, another one that looks so.
    fn marked(&self, ticket: &Ticket) -> bool {
        let (plain, mark) = ticket.0[..HEAD].split_at(PLAIN);
        self.mac(MARK, plain).as_ref()[..mark.len()] == *mark
    }
}

/// `PUT` at [`crate::DOOR_KEY_PATH`]: what the relay is to know the tickets of
/// this machine's apps by.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Door {
    pub door_key: DoorKey,
    /// The marks of removed apps.  Their tickets are worth nothing, and those
    /// of all others stay good.
    #[serde(default)]
    pub refused: Vec<DoorKey>,
}

/// How many [`Door::refused`] may be.
pub const MOST_REFUSED: usize = 64;

impl Door {
    /// Whether this machine made the ticket, for an app that it still knows.
    #[must_use]
    pub fn knows(&self, ticket: &Ticket) -> bool {
        self.door_key.made(ticket) && !self.refused.iter().any(|mark| mark.marked(ticket))
    }
}

impl Serialize for DoorKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.encode())
    }
}

impl<'de> Deserialize<'de> for DoorKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = Zeroizing::new(String::deserialize(deserializer)?);
        Self::decode(&text).ok_or_else(|| de::Error::custom("not a door key"))
    }
}

/// One that is not out of date.  Whether a machine made it is still to ask.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Ticket([u8; TICKET_LEN]);

/// Counted from 1970.
fn today() -> u16 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH);
    u16::try_from(since.unwrap_or_default().as_secs() / DAY).unwrap_or(u16::MAX)
}

impl Ticket {
    /// From the text of [`TICKET_HEADER`].
    #[must_use]
    pub fn read(text: &[u8]) -> Option<Self> {
        Self::read_on(text, today())
    }

    fn read_on(text: &[u8], today: u16) -> Option<Self> {
        if text.len() != (TICKET_LEN * 4).div_ceil(3) {
            return None;
        }
        let bytes: [u8; TICKET_LEN] = URL_SAFE_NO_PAD.decode(text).ok()?.try_into().ok()?;
        let last = u16::from_be_bytes([bytes[0], bytes[1]]);
        let days = today..=today.saturating_add(TICKET_DAYS + APART);
        days.contains(&last).then_some(Self(bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: u16 = 20_000;

    #[test]
    fn only_the_machines_own_and_only_in_time() {
        let (door, other) = (DoorKey::generate().unwrap(), DoorKey::generate().unwrap());
        let ticket = door.ticket_until(DAY, &other).unwrap();
        let read = |ticket: &[u8], today| {
            Ticket::read_on(URL_SAFE_NO_PAD.encode(ticket).as_bytes(), today)
        };
        for today in [DAY - TICKET_DAYS - APART, DAY - TICKET_DAYS, DAY] {
            let read = read(&ticket, today).expect("in time");
            assert!(door.made(&read) && !other.made(&read));
        }
        for today in [0, DAY - TICKET_DAYS - APART - 1, DAY + 1, u16::MAX] {
            assert!(read(&ticket, today).is_none());
        }
        // Whatever is changed in it, the day included.
        for bit in 0..TICKET_LEN * 8 {
            let mut changed = ticket;
            changed[bit / 8] ^= 1 << (bit % 8);
            let changed = read(&changed, DAY);
            assert!(changed.is_none_or(|changed| !door.made(&changed)), "{bit}");
        }
        for ticket in [&ticket[1..], &[&ticket[..], b"x"].concat(), b""] {
            assert!(read(ticket, DAY).is_none());
        }
        assert!(Ticket::read_on(&[b'='; 22], DAY).is_none());
        let now = URL_SAFE_NO_PAD.encode(door.ticket(TICKET_DAYS, &other).unwrap());
        assert!(door.made(&Ticket::read(now.as_bytes()).expect("in time")));
    }

    #[test]
    fn removing_one_app_leaves_the_others_their_tickets() {
        let own = DoorKey::generate().unwrap();
        let (gone, stays) = (own.mark_of(b"gone"), own.mark_of(b"stays"));
        assert!(gone != stays && gone == own.mark_of(b"gone"));
        let door_key = DoorKey::generate().unwrap();
        let of = |mark| {
            let ticket = |_| Ticket(door_key.ticket_until(DAY, mark).unwrap());
            (0..200).map(ticket).collect::<Vec<_>>()
        };
        let (of_gone, of_stays) = (of(&gone), of(&stays));
        let mut door = Door {
            door_key: door_key.clone(),
            refused: Vec::new(),
        };
        let known = |door: &Door, tickets: &[Ticket]| {
            tickets.iter().filter(|ticket| door.knows(ticket)).count()
        };
        assert_eq!(
            (known(&door, &of_gone), known(&door, &of_stays)),
            (200, 200)
        );
        door.refused.push(gone);
        assert_eq!(known(&door, &of_gone), 0);
        // One of them may look like the other's, and hardly ever two.
        assert!(known(&door, &of_stays) >= 198);
        let text = serde_json::to_string(&door).unwrap();
        assert!(serde_json::from_str::<Door>(&text).unwrap() == door);
        door.refused = vec![door_key.clone(); MOST_REFUSED];
        assert!(serde_json::to_vec(&door).unwrap().len() < 4096);
    }

    #[test]
    fn a_key_survives_json_and_says_nothing_in_a_log() {
        let door = DoorKey::generate().unwrap();
        let text = serde_json::to_string(&door).unwrap();
        assert!(serde_json::from_str::<DoorKey>(&text).unwrap() == door);
        assert_eq!(format!("{door:?}"), "DoorKey(..)");
        for bad in ["\"\"", "\"AAAA\"", "7"] {
            assert!(serde_json::from_str::<DoorKey>(bad).is_err());
        }
    }
}
