//! What a machine shows to let one more app in.

use std::{fmt, net::Ipv6Addr};

use aws_lc_rs::rand;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use tunnel_connector::{DoorKey, TICKET_LEN};
use zeroize::Zeroizing;

use crate::Fingerprint;

const SCHEME: &str = "agentuplink-sealed-0://";
/// Before the machine's own addresses.  An app from before them takes such an
/// invite for a damaged one.
const DIRECT: &str = "?direct=";
const SECRET_LEN: usize = 32;
/// The relay may see the ticket, so what is left has to be enough alone.
const _: () = assert!(SECRET_LEN - TICKET_LEN >= 16);

/// A machine's address, the key it must prove, and a secret that lets one app
/// in once.  As text it is a link or a QR code.
///
/// The first half of the secret is a ticket ([`tunnel_connector::Ticket`]),
/// which the app shows the relay when no place is left.  Only the other half
/// is never the relay's to know, and there is a whole key's worth in it.
///
/// It is no web address on purpose: a page of the relay's could read one that
/// a browser opened.
#[derive(Clone, Eq, PartialEq)]
pub struct Invite {
    /// At a relay, and empty for a machine that has none.
    pub hostname: String,
    pub machine: Fingerprint,
    /// Where the machine itself takes connections, each a host and a port.
    /// Any machine can have such an address on another network, so an app goes
    /// by the key alone.
    pub direct: Vec<String>,
    secret: Zeroizing<[u8; SECRET_LEN]>,
}

/// As many addresses of its own as a machine tells an app.
pub(crate) const MOST_DIRECT: usize = 8;

/// Whether `text` is a host and a port, such as `192.168.1.5:7443`,
/// `[fd00::5]:7443` or `desk.example.com:7443`.
#[must_use]
pub fn is_direct(text: &str) -> bool {
    let Some((host, port)) = text.rsplit_once(':') else {
        return false;
    };
    let port = port.bytes().all(|byte| byte.is_ascii_digit())
        && port.parse::<u16>().is_ok_and(|port| port > 0);
    let named = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.');
    let host = match host.strip_prefix('[') {
        Some(host) => host
            .strip_suffix(']')
            .is_some_and(|host| host.parse::<Ipv6Addr>().is_ok()),
        None => !host.is_empty() && host.len() <= 253 && host.bytes().all(named),
    };
    port && host
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InviteError;

impl fmt::Display for InviteError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("this is not an invite of a machine")
    }
}

impl std::error::Error for InviteError {}

impl fmt::Debug for Invite {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Invite")
            .field("hostname", &self.hostname)
            .field("machine", &self.machine)
            .field("direct", &self.direct)
            .finish_non_exhaustive()
    }
}

impl Invite {
    /// The ticket is good for today and tomorrow.
    pub(crate) fn new(
        hostname: String,
        machine: Fingerprint,
        direct: Vec<String>,
        door: &DoorKey,
    ) -> Result<Self, InviteError> {
        let mut secret = Zeroizing::new([0; SECRET_LEN]);
        rand::fill(&mut *secret).map_err(|_| InviteError)?;
        // No app has it yet that could be removed.
        let nobodys = DoorKey::generate().map_err(|_| InviteError)?;
        let ticket = door.ticket(1, &nobodys).map_err(|_| InviteError)?;
        secret[..TICKET_LEN].copy_from_slice(&ticket);
        Ok(Self {
            hostname,
            machine,
            direct,
            secret,
        })
    }

    pub(crate) fn secret(&self) -> String {
        URL_SAFE_NO_PAD.encode(*self.secret)
    }

    /// For [`crate::app::connect_websocket`].
    #[must_use]
    pub fn ticket(&self) -> String {
        URL_SAFE_NO_PAD.encode(&self.secret[..TICKET_LEN])
    }

    #[must_use]
    pub fn encode(&self) -> String {
        let (hostname, machine) = (&self.hostname, self.machine);
        let secret = self.secret();
        let direct = match &*self.direct {
            [] => String::new(),
            all => format!("{DIRECT}{}", all.join(",")),
        };
        format!("{SCHEME}{hostname}/{machine}.{secret}{direct}")
    }

    /// # Errors
    /// Anything that [`Self::encode`] does not make.
    pub fn decode(text: &str) -> Result<Self, InviteError> {
        let rest = text.trim().strip_prefix(SCHEME).ok_or(InviteError)?;
        let (hostname, keys) = rest.split_once('/').ok_or(InviteError)?;
        let (keys, direct) = match keys.split_once(DIRECT) {
            Some((keys, direct)) => (keys, direct.split(',').map(str::to_owned).collect()),
            None => (keys, Vec::new()),
        };
        let (machine, secret) = keys.split_once('.').ok_or(InviteError)?;
        let named = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b':');
        if (hostname.is_empty() && direct.is_empty())
            || hostname.len() > 260
            || !hostname.bytes().all(named)
            || direct.len() > MOST_DIRECT
            || !direct.iter().all(|it| is_direct(it))
        {
            return Err(InviteError);
        }
        let secret = Zeroizing::new(URL_SAFE_NO_PAD.decode(secret).map_err(|_| InviteError)?);
        Ok(Self {
            hostname: hostname.to_owned(),
            machine: Fingerprint::parse(machine).ok_or(InviteError)?,
            direct,
            secret: Zeroizing::new(secret.as_slice().try_into().map_err(|_| InviteError)?),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn invite(hostname: &str, direct: &[&str]) -> Invite {
        Invite::new(
            hostname.into(),
            Fingerprint::of(b"k"),
            direct.iter().map(ToString::to_string).collect(),
            &DoorKey::generate().unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn an_invite_names_where_the_machine_itself_is() {
        let relay = "app--home.example.test";
        for (hostname, direct) in [
            (relay, &["192.168.1.5:7443"][..]),
            (relay, &["10.0.0.2:1", "[fd00::5]:7443", "desk.lan:65535"]),
            ("", &["192.168.1.5:7443"]),
        ] {
            let invite = invite(hostname, direct);
            assert_eq!(Invite::decode(&invite.encode()).unwrap(), invite);
        }
        for wrong in [
            &["192.168.1.5"][..],
            &["192.168.1.5:0"],
            &["192.168.1.5:+1"],
            &["192.168.1.5:65536"],
            &["user@desk.lan:1"],
            &["desk.lan/path:1"],
            &["fd00::5:7443"],
            &["[fd00::5%en0]:7443"],
            &[""],
            &["a:1"; MOST_DIRECT + 1],
        ] {
            let text = invite(relay, wrong).encode();
            assert_eq!(Invite::decode(&text), Err(InviteError), "{text}");
        }
        assert_eq!(Invite::decode(&invite("", &[]).encode()), Err(InviteError));
    }

    #[test]
    fn an_invite_round_trips_and_hides_its_secret() {
        let invite = invite("app--home.example.test", &[]);
        let text = invite.encode();
        assert_eq!(Invite::decode(&text).unwrap(), invite);
        assert!(!format!("{invite:?}").contains(&invite.secret()));
        for wrong in [
            text.replace(SCHEME, "https://"),
            text.replace("app--home", "app/home"),
            text.replace("app--home", "user@home"),
            text[..text.len() - 1].to_owned(),
            text.replace('.', ""),
            String::new(),
        ] {
            assert_eq!(Invite::decode(&wrong), Err(InviteError), "{wrong}");
        }
    }
}
