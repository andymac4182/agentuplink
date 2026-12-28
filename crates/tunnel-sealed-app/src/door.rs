//! The address on the device.
//!
//! A port on 127.0.0.1 belongs to nobody: every program on the device can
//! ask there, and take the port once this app has let go of it.  So the
//! address is a port that the system picks and a secret in front of each
//! path, `http://127.0.0.1:PORT/SECRET/`.  The secret is taken off before
//! anything goes on, and whoever comes without it learns only that something
//! is there.
//!
//! It stands in the path because pictures, videos and web views load by
//! address and can say nothing else.

use std::{io, net::Ipv4Addr};

use aws_lc_rs::{constant_time::verify_slices_are_equal, rand};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

const SECRET_LEN: usize = 32;

/// Where the app asks.
#[derive(Clone)]
pub(crate) struct Address {
    pub(crate) port: u16,
    secret: Zeroizing<String>,
}

impl Address {
    fn new(port: u16) -> io::Result<Self> {
        let mut secret = Zeroizing::new([0; SECRET_LEN]);
        rand::fill(&mut *secret).map_err(io::Error::other)?;
        let secret = Zeroizing::new(URL_SAFE_NO_PAD.encode(*secret));
        Ok(Self { port, secret })
    }

    /// What the machine hears as the address the app asked for.
    pub(crate) fn authority(&self) -> String {
        format!("{}:{}", Ipv4Addr::LOCALHOST, self.port)
    }

    pub(crate) fn base_url(&self, scheme: &str) -> String {
        format!("{scheme}://{}/{}/", self.authority(), *self.secret)
    }

    /// The path that is meant, if the secret stands in front of it.  How long
    /// this takes says nothing about the secret.
    pub(crate) fn inside<'a>(&self, path: &'a str) -> Option<&'a str> {
        let (secret, rest) = path
            .strip_prefix('/')?
            .split_at_checked(self.secret.len())?;
        verify_slices_are_equal(secret.as_bytes(), self.secret.as_bytes()).ok()?;
        rest.starts_with('/').then_some(rest)
    }

    /// The same path from outside.
    pub(crate) fn outside(&self, path: &str) -> String {
        format!("/{}{path}", *self.secret)
    }
}

/// The port and all that came in by it.
pub(crate) struct Door {
    pub(crate) address: Address,
    /// `None` while the app is away.
    pub(crate) listener: Option<TcpListener>,
    /// Ends every connection that came in with this secret.
    pub(crate) inside: CancellationToken,
}

impl Door {
    /// `within` ends this one too.
    pub(crate) async fn new(within: &CancellationToken) -> io::Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        Ok(Self {
            address: Address::new(listener.local_addr()?.port())?,
            listener: Some(listener),
            inside: within.child_token(),
        })
    }

    /// Take the same port again.  Whoever took it meanwhile may have been
    /// asked for something, so then neither port nor secret are used again.
    pub(crate) async fn reopen(&mut self) -> io::Result<()> {
        self.listener = None;
        let address = (Ipv4Addr::LOCALHOST, self.address.port);
        self.listener = Some(TcpListener::bind(address).await?);
        Ok(())
    }
}

impl Drop for Door {
    fn drop(&mut self) {
        self.inside.cancel();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_whole_secret_leads_inside() {
        let address = Address::new(1).unwrap();
        let secret = address.secret.to_string();
        assert_eq!(secret.len(), 43);
        assert_eq!(address.inside(&address.outside("/a/b")), Some("/a/b"));
        assert_eq!(address.inside(&address.outside("/")), Some("/"));
        assert_eq!(address.outside("/x"), format!("/{secret}/x"));
        let other = Address::new(1).unwrap();
        for path in [
            String::new(),
            "/".into(),
            "/a/b".into(),
            format!("/{secret}"),
            format!("/{secret}x/a"),
            format!("/{}/a", &secret[..42]),
            format!("//{secret}/a"),
            format!("/{}/a", secret.to_uppercase()),
            format!("/%{}/a", &secret[1..]),
            other.outside("/a"),
            // No boundary of a character there.
            format!("/{}é/a", &secret[..42]),
        ] {
            assert_eq!(address.inside(&path), None, "{path}");
        }
    }
}
