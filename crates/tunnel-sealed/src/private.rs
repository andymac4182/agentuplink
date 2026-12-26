//! Which bodies may hold a password, a session or a token. Those are never
//! compressed (docs/compression.md), so their size says nothing about them.
//! The side that sends a body decides, from the call's path and the head of
//! the body.
//!
//! The same rule as for what the relay packs itself (`tunnel-http-bridge`,
//! `private.rs`).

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

/// Whether a call to `path` is about signing in, or hands out or takes a key.
pub(crate) fn private_path(path: &str) -> bool {
    let path = decoded(path);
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

/// Whether the head sets a cookie, or says that nobody may keep the body.
/// Answers with tokens have to say that (RFC 6749, section 5.1).
pub(crate) fn private_head(headers: &HeaderMap) -> bool {
    headers.contains_key(header::SET_COOKIE)
        || headers.get_all(header::CACHE_CONTROL).iter().any(|value| {
            value
                .as_bytes()
                .split(|byte| *byte == b',')
                .any(|directive| directive.trim_ascii().eq_ignore_ascii_case(b"no-store"))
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
            "/%zz",
            "/%4",
        ] {
            assert!(!private_path(path), "{path}");
        }
    }

    #[test]
    fn a_cookie_or_no_store_makes_a_body_private() {
        let head = |name: http::HeaderName, value: &'static str| {
            let mut headers = HeaderMap::new();
            headers.append(name.clone(), HeaderValue::from_static("max-age=1"));
            headers.append(name, HeaderValue::from_static(value));
            private_head(&headers)
        };
        assert!(head(header::SET_COOKIE, "a=1"));
        for (value, expected) in [
            ("no-store", true),
            ("private, No-Store", true),
            ("no-store,no-transform", true),
            ("no-cache", false),
            ("private, max-age=60", false),
            ("x-no-store", false),
        ] {
            assert_eq!(head(header::CACHE_CONTROL, value), expected, "{value}");
        }
        assert!(!private_head(&HeaderMap::new()));
    }
}
