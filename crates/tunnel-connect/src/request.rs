//! The forms in which a client asks for a connection.

use http::{HeaderMap, Method, header, request::Parts};
use hyper::ext::Protocol as Extended;
use tunnel_connector::{Protocol, Target, TargetHost};

mod form;

pub use form::Form;
use form::{Upgrade, upgrade_form};

/// What a request to connect says.
pub struct Asked {
    pub form: Form,
    /// `None` if it cannot be read.
    pub target: Option<Target>,
}

/// Whether a request is a CONNECT that names its target and nothing else.
#[must_use]
pub fn is_connect(parts: &Parts) -> bool {
    parts.method == Method::CONNECT && parts.extensions.get::<Extended>().is_none()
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
#[must_use]
pub fn asked(parts: &Parts) -> Option<Asked> {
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
    let (protocol, target) = Target::in_path(parts.uri.path())?;
    let extended = parts.extensions.get::<Extended>();
    let upgrade = match extended {
        Some(_) => Upgrade::Extended {
            connect: parts.method == Method::CONNECT,
        },
        None => {
            let get = parts.method == Method::GET;
            Upgrade::Legacy {
                get,
                connection_upgrade: get && has_token(&parts.headers, header::CONNECTION, "upgrade"),
            }
        }
    };
    let form = upgrade_form(upgrade, |form| {
        let token = match form {
            Form::WebSocket => "websocket",
            Form::Capsules => protocol.upgrade_token(),
            Form::Classic => return false,
        };
        match extended {
            Some(value) => value.as_str() == token,
            None => has_token(&parts.headers, header::UPGRADE, token),
        }
    })?;
    Some(Asked { form, target })
}

/// The device's public name means the device, as `localhost` does.
pub fn name_device(target: &mut Target, own: &str) {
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
    fn extended_connect_requires_the_connect_method_and_matching_protocol() {
        let path = "/.well-known/masque/udp/localhost/53/";
        let extended = |method, protocol: &'static str| {
            Request::builder()
                .method(method)
                .uri(path)
                .extension(Extended::from_static(protocol))
                .header("connection", "upgrade")
                .header("upgrade", "websocket")
        };

        assert_eq!(
            read(extended(Method::CONNECT, "connect-udp")),
            Some((Form::Capsules, Some("udp:localhost:53".to_owned())))
        );
        assert_eq!(read(extended(Method::GET, "websocket")), None);
        assert_eq!(read(extended(Method::CONNECT, "connect-tcp")), None);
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
