#![forbid(unsafe_code)]
//! The relay's end of HTTP CONNECT (docs/connect.md).
//!
//! A client asks in one of three [forms](Form).  This crate reads what it
//! asks for, says no in the words that each form has for it, and gives the
//! relay one stream of bytes whichever form it was.  Who may ask, and which
//! device is meant, is for the relay to decide first: a public address and
//! the HTTP proxy each have their own way.

mod carry;
mod request;
mod websocket;

use std::pin::Pin;

use axum::{
    extract::{FromRequestParts, WebSocketUpgrade},
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode, Version, header, request::Parts};
use hyper::upgrade::OnUpgrade;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite};
use tunnel_connector::{CapsuleIo, Protocol};

use carry::Whole;
pub use carry::{Carried, carry};
pub use request::{Asked, Form, asked, is_connect, name_device};

/// On a refusal, why.
pub const ERROR: &str = "agent-uplink-error";

/// Why a client gets no connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    /// The request names no target.
    BadTarget,
    SignIn,
    /// No device of this person's, and nobody learns whether of another's.
    NotYours,
    /// The device's owner has no rule for the target.
    NotAllowed,
    /// The device's program knows no such request, or has not joined again
    /// since the relay takes them.
    TooOld,
    Offline,
    Unreachable,
    Timeout,
    Busy,
    /// The relay cannot look something up, or another one is too old.
    Unavailable,
}

impl Refusal {
    /// What a device's own answer means, if it is not a connection.
    #[must_use]
    pub fn of_device(status: StatusCode) -> Self {
        match status {
            StatusCode::BAD_REQUEST => Self::BadTarget,
            StatusCode::FORBIDDEN => Self::NotAllowed,
            StatusCode::SERVICE_UNAVAILABLE => Self::Busy,
            StatusCode::GATEWAY_TIMEOUT => Self::Timeout,
            StatusCode::BAD_GATEWAY => Self::Unreachable,
            _ => Self::TooOld,
        }
    }

    /// The status, our name for it, the one of RFC 9209, and words.
    const fn about(self) -> (StatusCode, &'static str, &'static str, &'static str) {
        match self {
            Self::BadTarget => (
                StatusCode::BAD_REQUEST,
                "bad_target",
                "http_request_error",
                "name a host and a port, such as localhost:5900",
            ),
            Self::SignIn => (
                StatusCode::UNAUTHORIZED,
                "sign_in_required",
                "http_request_denied",
                "sign in as the device's owner; `tunnel-exit-node forward` does it for you",
            ),
            Self::NotYours => (
                StatusCode::FORBIDDEN,
                "not_your_device",
                "http_request_denied",
                "you have no device of this name",
            ),
            Self::NotAllowed => (
                StatusCode::FORBIDDEN,
                "not_allowed",
                "destination_ip_prohibited",
                "the device does not open this; `tunnel-exit-node allow` on it does",
            ),
            Self::TooOld => (
                StatusCode::BAD_GATEWAY,
                "device_too_old",
                "proxy_configuration_error",
                "the device's program is too old for this; update it and start it again",
            ),
            Self::Offline => (
                StatusCode::SERVICE_UNAVAILABLE,
                "device_offline",
                "destination_unavailable",
                "the device is not connected",
            ),
            Self::Unreachable => (
                StatusCode::BAD_GATEWAY,
                "service_unreachable",
                "connection_refused",
                "nothing answers there",
            ),
            Self::Timeout => (
                StatusCode::GATEWAY_TIMEOUT,
                "device_timeout",
                "connection_timeout",
                "the device did not get an answer in time",
            ),
            Self::Busy => (
                StatusCode::SERVICE_UNAVAILABLE,
                "busy",
                "connection_limit_reached",
                "too many connections",
            ),
            Self::Unavailable => (
                StatusCode::SERVICE_UNAVAILABLE,
                "unavailable",
                "proxy_internal_error",
                "the relay cannot do this now",
            ),
        }
    }

    /// The name for it that clients and logs get.
    #[must_use]
    pub const fn code(self) -> &'static str {
        self.about().1
    }

    #[must_use]
    pub fn answer(self, form: Form, version: Version) -> Response {
        let (status, code, error, words) = self.about();
        let mut response = (
            status,
            [
                (header::CONTENT_TYPE, "text/plain; charset=UTF-8"),
                (header::CACHE_CONTROL, "no-store"),
            ],
            format!("{words}\n"),
        )
            .into_response();
        let headers = response.headers_mut();
        headers.insert(ERROR, HeaderValue::from_static(code));
        if let Ok(value) = HeaderValue::try_from(format!("agentuplink; error={error}")) {
            headers.insert("proxy-status", value);
        }
        if self == Self::Busy {
            headers.insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
        }
        refused(response, form, version)
    }
}

/// Make an answer that is no connection one that such a client understands.
#[must_use]
pub fn refused(mut response: Response, form: Form, version: Version) -> Response {
    let proxy = form == Form::Classic;
    if response.status() == StatusCode::UNAUTHORIZED {
        let name = if proxy {
            *response.status_mut() = StatusCode::PROXY_AUTHENTICATION_REQUIRED;
            header::PROXY_AUTHENTICATE
        } else {
            header::WWW_AUTHENTICATE
        };
        let headers = response.headers_mut();
        headers.remove(header::WWW_AUTHENTICATE);
        for scheme in ["Bearer realm=\"device\"", "Basic realm=\"device\""] {
            headers.append(&name, HeaderValue::from_static(scheme));
        }
    }
    // A client may have sent bytes for the connection it hoped to have.
    // They must not be read as its next request (CVE-2025-64763).
    if version < Version::HTTP_2 {
        let close = HeaderValue::from_static("close");
        response.headers_mut().insert(header::CONNECTION, close);
    }
    response
}

/// Where a form has the client's token.
#[must_use]
pub fn carrier(form: Form) -> HeaderName {
    if form == Form::Classic {
        header::PROXY_AUTHORIZATION
    } else {
        header::AUTHORIZATION
    }
}

/// The token in a header: a bearer's, or the password of clients that know
/// nothing but names and passwords.
#[must_use]
pub fn token(headers: &HeaderMap, name: &HeaderName) -> Option<String> {
    let (scheme, value) = headers.get(name)?.to_str().ok()?.split_once(' ')?;
    if scheme.eq_ignore_ascii_case("bearer") {
        return Some(value.trim().to_owned());
    }
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let pair = String::from_utf8(STANDARD.decode(value.trim()).ok()?).ok()?;
    pair.split_once(':')
        .map(|(_, password)| password.to_owned())
}

trait Io: AsyncRead + AsyncWrite + Send {}
impl<T: AsyncRead + AsyncWrite + Send> Io for T {}

/// The client's side of a connection: its bytes, or its datagrams in capsules.
pub struct Client(Pin<Box<dyn Io>>);

impl Client {
    fn new(io: impl AsyncRead + AsyncWrite + Send + 'static) -> Self {
        Self(Box::pin(io))
    }
}

impl AsyncRead for Client {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buffer: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.0.as_mut().poll_read(cx, buffer)
    }
}

impl AsyncWrite for Client {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bytes: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        self.0.as_mut().poll_write(cx, bytes)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.0.as_mut().poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.0.as_mut().poll_shutdown(cx)
    }
}

/// Say yes, once the device has the connection.  `serve` gets the client as
/// soon as it has the answer, and never if it leaves before.
pub async fn accept<F>(
    form: Form,
    protocol: Protocol,
    mut parts: Parts,
    serve: impl FnOnce(Client) -> F + Send + 'static,
) -> Response
where
    F: Future<Output = ()> + Send + 'static,
{
    let version = parts.version;
    if form == Form::WebSocket {
        // A name some clients ask for and some require (websockify).
        return match WebSocketUpgrade::from_request_parts(&mut parts, &()).await {
            Ok(upgrade) => websocket::limits(upgrade)
                .protocols([protocol.upgrade_token(), "binary"])
                .on_upgrade(move |socket| {
                    serve(if protocol == Protocol::Udp {
                        Client::new(websocket::Datagrams::new(socket))
                    } else {
                        let bytes = websocket::Bytes::new(socket);
                        if bytes.has_capsules() {
                            Client::new(CapsuleIo::new(bytes))
                        } else {
                            Client::new(bytes)
                        }
                    })
                }),
            Err(wrong) => refused(wrong.into_response(), form, version),
        };
    }
    let Some(upgrade) = parts.extensions.remove::<OnUpgrade>() else {
        return Refusal::BadTarget.answer(form, version);
    };
    tokio::spawn(async move {
        let Ok(client) = upgrade.await else { return };
        let client = TokioIo::new(client);
        serve(match (form, protocol) {
            (Form::Capsules, Protocol::Tcp) => Client::new(CapsuleIo::new(client)),
            (Form::Classic, _) if version == Version::HTTP_2 => Client::new(Whole::new(client)),
            // UDP is in capsules already, which the device reads itself.
            _ => Client::new(client),
        })
        .await;
    });
    let mut response = StatusCode::OK.into_response();
    let headers = response.headers_mut();
    if form == Form::Capsules {
        headers.insert("capsule-protocol", HeaderValue::from_static("?1"));
        if version < Version::HTTP_2 {
            headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
            let token = HeaderValue::from_static(protocol.upgrade_token());
            headers.insert(header::UPGRADE, token);
            *response.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
        }
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_token_is_a_bearers_or_a_password() {
        let read = |value: &str| {
            let mut headers = HeaderMap::new();
            let value = HeaderValue::try_from(value).unwrap();
            headers.insert(header::PROXY_AUTHORIZATION, value);
            token(&headers, &carrier(Form::Classic))
        };
        assert_eq!(read("Bearer abc").as_deref(), Some("abc"));
        let basic = STANDARD.encode("anyone:a:b");
        assert_eq!(read(&format!("basic {basic}")).as_deref(), Some("a:b"));
        for wrong in ["abc", "Digest abc", "Basic ???", "Basic YWJj"] {
            assert_eq!(read(wrong), None, "{wrong}");
        }
    }

    #[test]
    fn a_refusal_leaves_no_connection_to_smuggle_in() {
        for (version, closes) in [(Version::HTTP_11, true), (Version::HTTP_2, false)] {
            let refused = Refusal::NotAllowed.answer(Form::Classic, version);
            assert_eq!(refused.headers().contains_key(header::CONNECTION), closes);
        }
        let classic = Refusal::SignIn.answer(Form::Classic, Version::HTTP_11);
        assert_eq!(classic.status().as_u16(), 407);
        assert!(classic.headers().contains_key(header::PROXY_AUTHENTICATE));
        let other = Refusal::SignIn.answer(Form::WebSocket, Version::HTTP_11);
        assert_eq!(other.status().as_u16(), 401);
        assert!(other.headers().contains_key(header::WWW_AUTHENTICATE));
    }
}
