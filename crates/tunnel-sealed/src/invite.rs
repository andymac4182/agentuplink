//! What a machine shows to let one more app in.

use std::fmt;

use aws_lc_rs::rand;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use tunnel_connector::{DoorKey, TICKET_LEN};
use zeroize::Zeroizing;

use crate::Fingerprint;

const SCHEME: &str = "agentuplink-sealed-0://";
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
    pub hostname: String,
    pub machine: Fingerprint,
    secret: Zeroizing<[u8; SECRET_LEN]>,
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
            .finish_non_exhaustive()
    }
}

impl Invite {
    /// The ticket is good for today and tomorrow.
    pub(crate) fn new(
        hostname: String,
        machine: Fingerprint,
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
        format!("{SCHEME}{hostname}/{machine}.{}", self.secret())
    }

    /// # Errors
    /// Anything that [`Self::encode`] does not make.
    pub fn decode(text: &str) -> Result<Self, InviteError> {
        let rest = text.trim().strip_prefix(SCHEME).ok_or(InviteError)?;
        let (hostname, keys) = rest.split_once('/').ok_or(InviteError)?;
        let (machine, secret) = keys.split_once('.').ok_or(InviteError)?;
        let named = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b':');
        if hostname.is_empty() || hostname.len() > 260 || !hostname.bytes().all(named) {
            return Err(InviteError);
        }
        let secret = Zeroizing::new(URL_SAFE_NO_PAD.decode(secret).map_err(|_| InviteError)?);
        Ok(Self {
            hostname: hostname.to_owned(),
            machine: Fingerprint::parse(machine).ok_or(InviteError)?,
            secret: Zeroizing::new(secret.as_slice().try_into().map_err(|_| InviteError)?),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_invite_round_trips_and_hides_its_secret() {
        let invite = Invite::new(
            "app--home.example.test".into(),
            Fingerprint::of(b"k"),
            &DoorKey::generate().unwrap(),
        )
        .unwrap();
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
