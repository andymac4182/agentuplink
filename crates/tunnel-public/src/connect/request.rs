//! The forms in which a client asks for a connection.

use http::{HeaderMap, Method, header, request::Parts};
use hyper::ext::Protocol as Extended;
use tunnel_connector::{Protocol, TEMPLATE, Target, TargetHost};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Form {
    /// `CONNECT host:port`.  Nothing in it but the name in TLS says which
    /// proxy it is for.
    Classic,
    /// `connect-tcp` or `connect-udp` at the template, as an upgrade of
    /// HTTP/1.1 or an extended CONNECT.
    Capsules,
    /// A WebSocket at the template, for what lets nothing else pass and for
    /// browsers: binary messages of a connection's bytes, or of one datagram.
    WebSocket,
}

impl Form {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Classic => "connect",
            Self::Capsules => "capsules",
            Self::WebSocket => "websocket",
        }
    }
}

pub(crate) struct Asked {
    pub form: Form,
    /// `None` if it cannot be read.
    pub target: Option<Target>,
}

/// Whether a request is a CONNECT that names its target and nothing else.
pub(crate) fn is_connect(parts: &Parts) -> bool {
    parts.method == Method::CONNECT && parts.extensions.get::<Extended>().is_none()
}

/// The `protocol/host/port` after the template.  Hosts are percent-encoded.
fn template(path: &str) -> Option<(Protocol, Option<Target>)> {
    let (protocol, rest) = path.strip_prefix(TEMPLATE)?.split_once('/')?;
    let protocol = Protocol::parse(protocol)?;
    let target = || {
        let (host, port) = rest.strip_suffix('/').unwrap_or(rest).split_once('/')?;
        let host = percent_decoded(host)?;
        // A zone is no part of an address that means the same elsewhere.
        Target::new(protocol, &host, port.parse().ok()?).ok()
    };
    Some((protocol, target()))
}

fn percent_decoded(text: &str) -> Option<String> {
    let mut decoded = Vec::with_capacity(text.len());
    let mut bytes = text.bytes();
    while let Some(byte) = bytes.next() {
        decoded.push(if byte == b'%' {
            let digits = [bytes.next()?, bytes.next()?];
            let digits = std::str::from_utf8(&digits).ok()?;
            u8::from_str_radix(digits, 16).ok()?
        } else {
            byte
        });
    }
    String::from_utf8(decoded).ok()
}

fn has_token(headers: &HeaderMap, name: header::HeaderName, wanted: &str) -> bool {
    headers
        .get_all(name)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|token| token.trim().eq_ignore_ascii_case(wanted))
}

/// What a request asks for, if it asks to connect at all.
pub(crate) fn asked(parts: &Parts) -> Option<Asked> {
    if is_connect(parts) {
        let target = parts.uri.authority().and_then(|authority| {
            Target::new(Protocol::Tcp, authority.host(), authority.port_u16()?).ok()
        });
        // `user@host` is no authority of a CONNECT.
        let plain = parts
            .uri
            .authority()
            .is_some_and(|authority| !authority.as_str().contains('@'));
        return Some(Asked {
            form: Form::Classic,
            target: target.filter(|_| plain),
        });
    }
    let (protocol, target) = template(parts.uri.path())?;
    let is = |token: &str| match parts.extensions.get::<Extended>() {
        Some(extended) => parts.method == Method::CONNECT && extended.as_str() == token,
        None => {
            parts.method == Method::GET
                && has_token(&parts.headers, header::CONNECTION, "upgrade")
                && has_token(&parts.headers, header::UPGRADE, token)
        }
    };
    let form = if is("websocket") {
        Form::WebSocket
    } else if is(protocol.upgrade_token()) {
        Form::Capsules
    } else {
        return None;
    };
    Some(Asked { form, target })
}

/// The device's public name means the device, as `localhost` does.
pub(super) fn name_device(target: &mut Target, own: &str) {
    if matches!(&target.host, TargetHost::Name(name) if name == own) {
        target.host = TargetHost::this_device();
    }
}

#[cfg(test)]
mod tests {
    use http::Request;

    use super::*;

    fn read(request: http::request::Builder) -> Option<(Form, Option<String>)> {
        let (parts, ()) = request.body(()).unwrap().into_parts();
        asked(&parts).map(|asked| (asked.form, asked.target.map(|it| it.to_string())))
    }

    #[test]
    fn a_connect_names_its_target() {
        for (uri, target) in [
            ("localhost:5900", Some("tcp:localhost:5900")),
            ("[::1]:22", Some("tcp:[::1]:22")),
            ("db.internal:5432", Some("tcp:db.internal:5432")),
            ("me@db.internal:5432", None),
            ("db.internal", None),
            ("127.1:80", None),
        ] {
            let found = read(Request::builder().method("CONNECT").uri(uri));
            assert_eq!(
                found,
                Some((Form::Classic, target.map(str::to_owned))),
                "{uri}"
            );
        }
    }

    #[test]
    fn an_upgrade_is_one_only_at_the_template() {
        let upgrade = |path: &str, token: &str| {
            Request::get(path)
                .header("connection", "keep-alive, Upgrade")
                .header("upgrade", token)
        };
        let tcp = "/.well-known/masque/tcp/localhost/5900/";
        let udp = "/.well-known/masque/udp/%3A%3A1/53/";
        let some = |form, target: &str| Some((form, Some(target.to_owned())));
        assert_eq!(
            read(upgrade(tcp, "connect-tcp")),
            some(Form::Capsules, "tcp:localhost:5900")
        );
        assert_eq!(
            read(upgrade(udp, "connect-udp")),
            some(Form::Capsules, "udp:[::1]:53")
        );
        assert_eq!(
            read(upgrade(tcp, "WebSocket")),
            some(Form::WebSocket, "tcp:localhost:5900")
        );
        assert_eq!(read(upgrade(udp, "connect-tcp")), None);
        assert_eq!(read(Request::get(tcp)), None);
        assert_eq!(read(upgrade("/ws", "websocket")), None);
        for wrong in [
            "tcp/localhost",
            "tcp/a%zz/1/",
            "tcp/localhost/0/",
            "tcp/a%2Fb/1/",
            "tcp/fe80::1%25eth0/1",
        ] {
            let path = format!("/.well-known/masque/{wrong}");
            assert_eq!(
                read(upgrade(&path, "websocket")),
                Some((Form::WebSocket, None)),
                "{wrong}"
            );
        }
    }
}
