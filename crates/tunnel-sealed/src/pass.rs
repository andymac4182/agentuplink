//! How a machine tells an app that it knows from a crowd of strangers, before
//! the handshake that proves who it is.
//!
//! An app far away needs some round trips for that handshake, and strangers
//! who come faster would push it out meanwhile.  So it adds a pass to its
//! request: a MAC over how its TLS begins, under a key made of its public key,
//! or of its invite.  Those two only ever travel encrypted, so neither
//! strangers nor the relay know them, and to the relay every pass looks new.
//!
//! A pass lets nobody in.  It is worth a place to finish the handshake in, no
//! more, and one that somebody read and repeats is worth that too.  A machine
//! that takes connections itself talks to nobody without one, and there each is
//! good once ([`Used`]).

use std::{
    collections::VecDeque,
    sync::Arc,
    time::{Duration, Instant},
};

use aws_lc_rs::{
    digest::{Context, SHA256},
    hmac::{HMAC_SHA256, Key, sign, verify},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use tokio::sync::{Semaphore, watch};
use zeroize::Zeroizing;

use crate::{Fingerprint, Store};

/// Beside [`crate::FIRST`], as base64url.
pub(crate) const PASS: &str = "x-sealed-pass";
const LABEL: &[u8] = b"agentuplink-sealed-pass-1\0";
const KEY_LABEL: &[u8] = b"agentuplink-sealed-pass-key-1\0";

/// What an app, or whoever has an invite, makes its passes with.
#[derive(Clone)]
pub(crate) struct PassKey(Zeroizing<[u8; 32]>);

impl PassKey {
    /// From an app's public key as an uncompressed point, or the secret of an
    /// invite.
    pub(crate) fn of(known: &[u8]) -> Self {
        let mut hash = Context::new(&SHA256);
        hash.update(KEY_LABEL);
        hash.update(known);
        let mut key = Zeroizing::new([0; 32]);
        key.copy_from_slice(hash.finish().as_ref());
        Self(key)
    }

    pub(crate) fn encode(&self) -> Zeroizing<String> {
        Zeroizing::new(URL_SAFE_NO_PAD.encode(*self.0))
    }

    pub(crate) fn decode(text: &str) -> Option<Self> {
        let bytes = Zeroizing::new(URL_SAFE_NO_PAD.decode(text).ok()?);
        Some(Self(Zeroizing::new(bytes.as_slice().try_into().ok()?)))
    }

    fn key(&self) -> Key {
        Key::new(HMAC_SHA256, &*self.0)
    }

    /// For a connection whose TLS begins with `first`.
    pub(crate) fn pass(&self, first: &[u8]) -> String {
        URL_SAFE_NO_PAD.encode(sign(&self.key(), &message(first)))
    }
}

fn message(first: &[u8]) -> Vec<u8> {
    [LABEL, first].concat()
}

/// Somebody who can make passes that this machine takes.
#[derive(Clone, Debug)]
pub(crate) struct Known {
    /// Of the app's key, or of the invite.
    pub(crate) id: Fingerprint,
    /// Removed, used or out of date: it hears why, and that is all.
    pub(crate) past: bool,
    key: Key,
}

impl Known {
    pub(crate) fn new(id: Fingerprint, past: bool, key: &PassKey) -> Self {
        let key = key.key();
        Self { id, past, key }
    }
}

/// Which of `known` made this pass, for this connection.  Each comparison
/// takes the same time whatever differs, and all are made, so the time tells
/// no more than how many are known.
pub(crate) fn whose<'a>(pass: &[u8], first: &[u8], known: &'a [Known]) -> Option<&'a Known> {
    let message = message(first);
    known.iter().fold(None, |found, known| {
        let made = verify(&known.key, &message, pass).is_ok();
        if made { Some(known) } else { found }
    })
}

/// When the files were last read, and all that were known then.
#[derive(Debug, Default)]
struct Read {
    last: Option<(Instant, Arc<[Known]>)>,
    /// What was read before this lacks an app.
    changed: Option<Instant>,
}

/// How old what is known may be.  Nobody hands a link on faster.
const FRESH: Duration = Duration::from_millis(20);

/// Whose passes the machine takes.  Everybody can send something that looks
/// like one, so it is compared with what is in memory, and however many come,
/// the files are read a few times a second at most, by one at a time.
#[derive(Debug)]
pub(crate) struct Expected {
    turn: Arc<Semaphore>,
    read: Arc<watch::Sender<Read>>,
}

impl Expected {
    pub(crate) fn new() -> Self {
        Self {
            turn: Arc::new(Semaphore::new(1)),
            read: Arc::default(),
        }
    }

    fn fresh(&self) -> Option<Arc<[Known]>> {
        let read = self.read.borrow();
        let (began, known) = read.last.as_ref()?;
        let whole = read.changed.is_none_or(|changed| changed <= *began);
        (whole && began.elapsed() < FRESH).then(|| known.clone())
    }

    /// An app came in, and comes again at once with a pass of its own.
    pub(crate) fn changed(&self) {
        self.read
            .send_modify(|read| read.changed = Some(Instant::now()));
    }

    pub(crate) async fn now(&self, store: &Store) -> Arc<[Known]> {
        if let Some(known) = self.fresh() {
            return known;
        }
        let turn = self.turn.clone().acquire_owned().await;
        // Somebody else may have read them meanwhile.
        if let Some(known) = self.fresh() {
            return known;
        }
        let (store, read) = (store.clone(), self.read.clone());
        let look = move || {
            // Kept until the end, also when whoever asked is gone by then.
            let _turn = turn;
            let began = Instant::now();
            let known: Arc<[_]> = store.expected().into();
            read.send_modify(|read| read.last = Some((began, known.clone())));
            known
        };
        let known = tokio::task::spawn_blocking(look).await;
        known.unwrap_or_else(|_| Vec::new().into())
    }
}

/// How the connections of the last known apps began, so that who read one on
/// the network cannot use it again.  No app begins two alike.  Only those with
/// a pass are kept, so strangers cannot make the machine forget any.
#[derive(Debug, Default)]
pub(crate) struct Used(watch::Sender<VecDeque<Fingerprint>>);

/// Whoever repeats one from before these, or from before a restart, gets as far
/// as TLS.  There they lack the secret that belongs to it.
const REMEMBERED: usize = 4096;

impl Used {
    pub(crate) fn first_time(&self, first: &[u8]) -> bool {
        let id = Fingerprint::of(first);
        self.0.send_if_modified(|used| {
            if used.contains(&id) {
                return false;
            }
            used.truncate(REMEMBERED - 1);
            used.push_front(id);
            true
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// T3 Code's desktop app has the same line in its tests
    /// (`sealedConnection.test.ts`).
    #[test]
    fn it_is_what_the_app_makes() {
        let key = PassKey::of(b"a link");
        let made = key.pass(b"hello");
        assert_eq!(made, "ge4UpCYHF0eHbYJTi9nOi-aKwfv4wOSC0gHY3T0PAmY");
        let made = URL_SAFE_NO_PAD.decode(made).unwrap();
        let known = [b"another" as &[u8], b"a link", b"a third"]
            .map(|it| Known::new(Fingerprint::of(it), false, &PassKey::of(it)));
        let id = |found: Option<&Known>| found.map(|it| it.id);
        let link = Some(Fingerprint::of(b"a link"));
        assert_eq!(id(whose(&made, b"hello", &known)), link);
        assert_eq!(id(whose(&made, b"hallo", &known)), None);
        assert_eq!(id(whose(&made[..16], b"hello", &known)), None);
        assert_eq!(id(whose(b"", b"hello", &known)), None);
        let again = PassKey::decode(&key.encode()).unwrap();
        assert_eq!(again.pass(b"hello"), key.pass(b"hello"));
    }

    #[test]
    fn a_fingerprint_makes_no_pass() {
        let point = b"an app's public key";
        let id = Fingerprint::of(point);
        let app = [Known::new(id, false, &PassKey::of(point))];
        for guess in [&id.0[..], id.to_string().as_bytes()] {
            for made in [
                PassKey::of(guess).pass(b"hello"),
                PassKey(Zeroizing::new(id.0)).pass(b"hello"),
            ] {
                let made = URL_SAFE_NO_PAD.decode(made).unwrap();
                assert!(whose(&made, b"hello", &app).is_none());
            }
        }
    }

    #[test]
    fn each_is_good_once() {
        let used = Used::default();
        assert!(used.first_time(b"0") && !used.first_time(b"0"));
        for n in 1..REMEMBERED {
            assert!(used.first_time(&n.to_be_bytes()));
        }
        assert!(!used.first_time(b"0"));
        assert_eq!(used.0.borrow().len(), REMEMBERED);
    }
}
