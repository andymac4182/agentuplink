//! How a machine tells an app that it knows from a crowd of strangers, before
//! the handshake that proves who it is.
//!
//! An app far away needs some round trips for that handshake, and strangers
//! who come faster would push it out meanwhile.  So it adds a pass to its
//! request: a MAC over how its TLS begins, under the fingerprint of its key,
//! or of its invite.  Those two only ever travel encrypted, so neither
//! strangers nor the relay know them, and to the relay every pass looks new.
//!
//! A pass lets nobody in.  It is worth a place to finish the handshake in, no
//! more, and one that somebody read and repeats is worth that too.

use aws_lc_rs::hmac::{HMAC_SHA256, Key, sign, verify};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

use crate::Fingerprint;

/// Beside [`crate::FIRST`], as base64url.
pub(crate) const PASS: &str = "x-sealed-pass";
const LABEL: &[u8] = b"agentuplink-sealed-pass-0\0";

fn message(first: &[u8]) -> Vec<u8> {
    [LABEL, first].concat()
}

/// For a connection whose TLS begins with `first`.
pub(crate) fn pass(id: Fingerprint, first: &[u8]) -> String {
    let key = Key::new(HMAC_SHA256, &id.0);
    URL_SAFE_NO_PAD.encode(sign(&key, &message(first)))
}

/// Which of `known` made this pass, for this connection.
pub(crate) fn whose(
    pass: &[u8],
    first: &[u8],
    known: impl IntoIterator<Item = Fingerprint>,
) -> Option<Fingerprint> {
    let message = message(first);
    known
        .into_iter()
        .find(|id| verify(&Key::new(HMAC_SHA256, &id.0), &message, pass).is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// T3 Code's desktop app has the same line in its tests
    /// (`sealedConnection.test.ts`).
    #[test]
    fn it_is_what_the_app_makes() {
        let id = Fingerprint::of(b"a link");
        let made = pass(id, b"hello");
        assert_eq!(made, "SW72-o8XLhB0SZZtBMXnNBklpWBbCzeBaR6RClubDkE");
        let made = URL_SAFE_NO_PAD.decode(made).unwrap();
        let known = [Fingerprint::of(b"another"), id];
        assert_eq!(whose(&made, b"hello", known), Some(id));
        assert_eq!(whose(&made, b"hallo", known), None);
        assert_eq!(whose(&made[..16], b"hello", known), None);
        assert_eq!(whose(b"", b"hello", known), None);
    }
}
