//! Which bodies may hold a password, a session or a token. Those are never
//! compressed (docs/compression.md), so their size says nothing about them.
//! The side that sends a body decides, from the call's path and the head of
//! the body.

use http::{HeaderMap, header};

/// Any of these in a part of the path, wherever it stands.
const ANYWHERE: [&str; 13] = [
    "token",
    "passw",
    "secret",
    "credential",
    "oauth",
    "signin",
    "signup",
    "login",
    "logon",
    "apikey",
    "authent",
    "authoriz",
    "authoris",
];

/// These only as a word of their own: `author` is not `auth`. `sign` is for
/// `sign-in`, and `connect`, `pair`, `redeem` and `approve` are T3 Code's.
const WORDS: [&str; 16] = [
    "auth", "sign", "sso", "saml", "oidc", "otp", "totp", "mfa", "key", "keys", "jwt", "callback",
    "connect", "pair", "redeem", "approve",
];

/// How often a path is decoded. Some services, or a proxy and the service
/// behind it, do it twice.
const DECODINGS: usize = 3;

/// Whether a call to `path` is about signing in, or hands out or takes a key.
/// A path that is still encoded after a few times counts as one: nobody
/// writes that without wanting to hide something.
pub(crate) fn private_path(path: &str) -> bool {
    let mut path = path.to_ascii_lowercase();
    for _ in 0..DECODINGS {
        let next = decoded(&path);
        if names_a_secret(&next) {
            return true;
        }
        if next == path {
            return false;
        }
        path = next;
    }
    decoded(&path) != path
}

fn names_a_secret(path: &str) -> bool {
    path.split('/').any(|part| {
        ANYWHERE.iter().any(|name| part.contains(name))
            || part
                .split(|c: char| !c.is_ascii_alphanumeric())
                .any(|word| WORDS.contains(&word))
    })
}

/// In lower case and without `%` escapes, as the service may read it: a page
/// elsewhere can write `/%61uth` in a link.
fn decoded(path: &str) -> String {
    let hex = |byte: Option<&u8>| char::from(*byte?).to_digit(16);
    let bytes = path.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while let Some(&byte) = bytes.get(at) {
        let escaped = (byte == b'%')
            .then(|| Some(hex(bytes.get(at + 1))? * 16 + hex(bytes.get(at + 2))?))
            .flatten();
        out.push(escaped.map_or(byte, |value| value as u8));
        at += if escaped.is_some() { 3 } else { 1 };
    }
    String::from_utf8_lossy(&out).to_ascii_lowercase()
}

/// Whether the head says that nobody may keep the body. An answer with a token
/// has to (RFC 6749, section 5.1), but many services say it of every answer.
pub(crate) fn no_store(headers: &HeaderMap) -> bool {
    headers.get_all(header::CACHE_CONTROL).iter().any(|value| {
        value
            .as_bytes()
            .split(|byte| *byte == b',')
            .any(|directive| directive.trim_ascii().eq_ignore_ascii_case(b"no-store"))
    })
}

/// What the head of a body says about packing it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PrivateHead {
    /// Never: it sets a cookie, or is `no-store` and may be as short as an
    /// answer with a token.
    Always,
    /// A `no-store` body of unknown length: only what follows this many bytes.
    Until(u64),
    No,
}

/// A `no-store` body this long is a page or a list, not a token.
const LARGE_BODY_BYTES: u64 = 65_536;

pub(crate) fn private_head(headers: &HeaderMap, declared: Option<u64>) -> PrivateHead {
    if headers.contains_key(header::SET_COOKIE) {
        return PrivateHead::Always;
    }
    if !no_store(headers) {
        return PrivateHead::No;
    }
    // However long it runs, each event is a short answer of its own.
    if is_event_stream(headers) {
        return PrivateHead::Always;
    }
    match declared {
        Some(length) if length >= LARGE_BODY_BYTES => PrivateHead::No,
        Some(_) => PrivateHead::Always,
        None => PrivateHead::Until(LARGE_BODY_BYTES),
    }
}

pub(crate) fn is_event_stream(headers: &HeaderMap) -> bool {
    const KIND: &[u8] = b"text/event-stream";
    headers.get(header::CONTENT_TYPE).is_some_and(|value| {
        value
            .as_bytes()
            .split(|byte| *byte == b';')
            .next()
            .is_some_and(|kind| kind.trim_ascii().eq_ignore_ascii_case(KIND))
    })
}

#[cfg(test)]
mod tests {
    use http::HeaderValue;

    use super::*;

    /// Every route by which T3 Code signs in, or gives out or takes a key.
    #[test]
    fn t3_codes_sign_in_and_token_paths_are_private() {
        for path in [
            "/api/auth/session",
            "/api/auth/browser-session",
            "/api/auth/websocket-ticket",
            "/api/auth/websocket-ticket/voice",
            "/api/auth/pairing-token",
            "/api/auth/pairing-links/revoke",
            "/api/auth/clients/revoke",
            "/api/auth/clients/revoke-others",
            "/api/auth/connect-devices/approve",
            "/api/auth/connect-devices/revoke",
            "/oauth/token",
            "/oauth/mcp/register",
            "/oauth/mcp/authorize",
            "/oauth/mcp/approval",
            "/oauth/mcp/decision",
            "/oauth/mcp/token",
            "/oauth/mcp/revoke",
            "/connect-agent",
            "/approve-agent",
            "/callback",
            "/api/connect/link-proof",
            "/api/connect/relay-config",
            "/api/connect/link-state",
            "/api/voice/cloud/keys",
            "/api/voice/cloud/openai/key",
            "/api/voice/cloud/openrouter/sign-in",
            "/api/voice/cloud/openrouter/sign-in/code",
            "/api/voice/cloud/openrouter/sign-in/status",
            "/api/voice/cloud/openrouter/callback",
            "/api/guest/redeem",
        ] {
            assert!(private_path(path), "{path}");
        }
    }

    #[test]
    fn other_sign_in_paths_are_private_however_they_are_written() {
        for path in [
            "/login",
            "/Login.php",
            "/users/sign_in",
            "/SignIn",
            "/auth",
            "/v1/api-keys",
            "/apiKey/new",
            "/authorize",
            "/reset-password",
            "/%61uth/session",
            "/a/%4C%6fgin",
            "/x%2Fauth%2Fy",
            "/%2561uth/session",
            "/%252561uth/session",
            "/x%252Fauth",
            // Encoded more often than anyone does.
            "/%25252561uth/session",
            "/%2525252561uth/session",
            "/%25252520",
            "//auth",
            "/sso/saml",
            "/.well-known/oauth-authorization-server",
        ] {
            assert!(private_path(path), "{path}");
        }
    }

    #[test]
    fn ordinary_paths_are_not_private() {
        for path in [
            "/",
            "",
            "/index.html",
            "/api/projects",
            "/api/orchestration/threads/7f/transcript",
            "/api/attachments/upload/abc",
            "/api/assets/abc/file.js",
            "/authors",
            "/keyboard.js",
            "/design/signal",
            "/v1/messages",
            "/src/main.tsx",
            "/100%",
            "/100%25",
            "/a%20b/%C3%A9",
            "/a%2520b",
            "/%252F",
            "/%zz",
            "/%4",
        ] {
            assert!(!private_path(path), "{path}");
        }
    }

    fn head(lines: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in lines {
            headers.append(*name, HeaderValue::from_static(value));
        }
        headers
    }

    #[test]
    fn no_store_is_found_among_other_directives() {
        for (value, expected) in [
            ("no-store", true),
            ("private, No-Store", true),
            ("no-store,no-transform", true),
            ("no-cache", false),
            ("private, max-age=60", false),
            ("x-no-store", false),
        ] {
            let headers = head(&[("cache-control", "max-age=1"), ("cache-control", value)]);
            assert_eq!(no_store(&headers), expected, "{value}");
        }
        assert!(!no_store(&HeaderMap::new()));
    }

    #[test]
    fn a_no_store_body_is_private_unless_it_is_large() {
        use PrivateHead::{Always, No, Until};
        let store = ("cache-control", "no-store");
        for (lines, declared, expected) in [
            (&[][..], None, No),
            (&[], Some(100), No),
            (&[store], Some(100), Always),
            (&[store], Some(65_535), Always),
            (&[store], Some(65_536), No),
            (&[store], Some(u64::MAX), No),
            (&[store], None, Until(65_536)),
            (
                &[store, ("content-type", "Text/Event-Stream ; charset=utf-8")],
                None,
                Always,
            ),
            (
                &[store, ("content-type", "text/event-stream")],
                Some(65_536),
                Always,
            ),
            (&[("content-type", "text/event-stream")], None, No),
            (&[("content-type", "text/event-stream")], Some(65_536), No),
            (&[("set-cookie", "a=1")], None, Always),
            (&[("set-cookie", "a=1")], Some(1 << 30), Always),
            (&[("set-cookie", "a=1"), store], Some(1 << 30), Always),
        ] {
            let found = private_head(&head(lines), declared);
            assert_eq!(found, expected, "{lines:?} {declared:?}");
        }
    }
}
