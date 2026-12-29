/// How a client asks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Form {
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
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Classic => "connect",
            Self::Capsules => "capsules",
            Self::WebSocket => "websocket",
        }
    }
}

pub(super) enum Upgrade {
    Extended { connect: bool },
    Legacy { get: bool, connection_upgrade: bool },
}

pub(super) fn upgrade_form(upgrade: Upgrade, accepts: impl Fn(Form) -> bool) -> Option<Form> {
    let enabled = match upgrade {
        Upgrade::Extended { connect } => connect,
        Upgrade::Legacy {
            get,
            connection_upgrade,
        } => get && connection_upgrade,
    };
    if !enabled {
        return None;
    }
    [Form::WebSocket, Form::Capsules]
        .into_iter()
        .find(|&form| accepts(form))
}
