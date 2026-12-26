//! The machine manager beside the relay (docs/cloud-machines.md): what is
//! passed on to it, and the passes it makes.
//!
//! The two share a secret.  With it the relay proves itself to the manager,
//! and knows the manager's passes without asking.
//!
//! A pass lets a cloud machine join a person's account, once.  It has the form
//! of an email address, so that a program which asks an address for approval
//! can show it unchanged.  `.invalid` never is a real domain.

use std::{fmt, net::SocketAddr, path::Path, time::Duration};

use aws_lc_rs::hmac;
use bytes::Bytes;
use http::{Method, Request, StatusCode, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper_util::rt::TokioIo;
use serde::{Deserialize, de::DeserializeOwned};
use tokio::net::TcpStream;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{config, digest::from_base64url};

const DOMAIN: &str = "@machine.invalid";
const PASS: &str = "agentuplink-machine-pass-v1";
const ENDED: &str = "agentuplink-machine-ended-v1";
const GIT: &str = "agentuplink-machine-git-v1";
/// The manager gives them an hour.
const LONGEST_SECONDS: i64 = 24 * 60 * 60;
const MIN_SECRET: usize = 32;
/// Longer than the manager waits for a change, or looks for unsaved work, and
/// shorter than CloudFront waits for an answer.
pub const DEADLINE: Duration = Duration::from_secs(28);
/// A list of some thousand machines.
const MAX_ANSWER: usize = 8 * 1024 * 1024;

/// Which machine may join, and whose it is.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct MachinePass {
    pub account: String,
    pub machine: String,
    pub expires_at: i64,
}

/// A machine that was deleted, and the environment that ran on it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct MachineEnded {
    pub account: String,
    pub machine: String,
    pub environment: String,
    pub expires_at: i64,
}

/// What a machine shows for access to its repository.  The manager takes the
/// ticket in it once.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct GitTicket {
    pub account: String,
    pub machine: String,
    pub ticket: String,
    pub expires_at: i64,
}

/// Whom a request to the manager is for.
#[derive(Clone, Copy, Debug)]
pub struct Asker<'a> {
    pub tenant: Uuid,
    /// The tenant's own address, which its machines join at.
    pub origin: &'a str,
    pub account: &'a str,
    pub admin: bool,
}

/// The manager did not answer, or not in time.
#[derive(Debug)]
pub struct Unanswered(String);

impl fmt::Display for Unanswered {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "the machine manager: {}", self.0)
    }
}

pub struct Machines {
    /// Of what the manager signs.
    key: hmac::Key,
    manager: Option<SocketAddr>,
    secret: Zeroizing<String>,
}

impl Machines {
    /// # Errors
    /// A secret that cannot be read or is too short.
    pub fn load(config: &config::Machines) -> Result<Self, String> {
        let file: &Path = &config.secret_file;
        let secret = std::fs::read_to_string(file)
            .map(Zeroizing::new)
            .map_err(|error| format!("{}: {error}", file.display()))?;
        Self::new(secret.trim(), config.manager)
            .ok_or_else(|| format!("{}: needs at least {MIN_SECRET} characters", file.display()))
    }

    fn new(secret: &str, manager: Option<SocketAddr>) -> Option<Self> {
        (secret.len() >= MIN_SECRET).then(|| Self {
            key: hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes()),
            manager,
            secret: Zeroizing::new(secret.to_owned()),
        })
    }

    /// Whether there is a manager to pass requests on to.
    #[must_use]
    pub fn has_manager(&self) -> bool {
        self.manager.is_some()
    }

    /// Ask the manager, and answer with what it says.  `target` is a path that
    /// the caller has checked: the manager trusts whatever comes from here.
    ///
    /// # Errors
    /// No answer.  Whether the manager did what was asked is not known then.
    pub async fn ask(
        &self,
        asker: Asker<'_>,
        method: Method,
        target: &str,
        body: Bytes,
    ) -> Result<(StatusCode, Bytes), Unanswered> {
        let address = self
            .manager
            .ok_or_else(|| Unanswered("public.machines.manager is not set".into()))?;
        tokio::time::timeout(DEADLINE, self.send(address, asker, method, target, body))
            .await
            .map_err(|_| Unanswered("timeout".into()))?
    }

    async fn send(
        &self,
        address: SocketAddr,
        asker: Asker<'_>,
        method: Method,
        target: &str,
        body: Bytes,
    ) -> Result<(StatusCode, Bytes), Unanswered> {
        let failed = |error: &dyn fmt::Display| Unanswered(error.to_string());
        let mut request = Request::builder()
            .method(method)
            .uri(target)
            .header(header::HOST, address.to_string())
            .header(header::CONTENT_TYPE, "application/json")
            .header(
                header::AUTHORIZATION,
                format!("Bearer {}", self.secret.as_str()),
            )
            .header("x-agentuplink-tenant", asker.tenant.to_string())
            .header("x-agentuplink-origin", asker.origin)
            .header("x-agentuplink-account", asker.account);
        if asker.admin {
            request = request.header("x-agentuplink-admin", "1");
        }
        let request = request
            .body(Full::new(body))
            .map_err(|error| failed(&error))?;
        let tcp = TcpStream::connect(address)
            .await
            .map_err(|error| failed(&error))?;
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
            .await
            .map_err(|error| failed(&error))?;
        // It ends with this request, however that ends, so the manager stops
        // waiting for an app that has gone.
        let mut connection = tokio::task::JoinSet::from_iter([connection]);
        let response = sender
            .send_request(request)
            .await
            .map_err(|error| failed(&error))?;
        let status = response.status();
        let body = Limited::new(response.into_body(), MAX_ANSWER)
            .collect()
            .await
            .map_err(|error| failed(&error))?
            .to_bytes();
        connection.abort_all();
        Ok((status, body))
    }

    /// The pass in an address, if this manager made it for the tenant at
    /// `origin` and it still holds.  Whether it was used is for the caller.
    #[must_use]
    pub fn read(&self, origin: &str, address: &str, now: i64) -> Option<MachinePass> {
        let pass: MachinePass = self.signed(PASS, origin, address.strip_suffix(DOMAIN)?)?;
        holds(pass.expires_at, now).then_some(pass)
    }

    /// As [`Self::read`], for the word that a machine is gone.
    #[must_use]
    pub fn read_ended(&self, origin: &str, said: &str, now: i64) -> Option<MachineEnded> {
        let ended: MachineEnded = self.signed(ENDED, origin, said)?;
        holds(ended.expires_at, now).then_some(ended)
    }

    /// As [`Self::read`], for a machine that wants to reach its repository.
    #[must_use]
    pub fn read_git(&self, origin: &str, said: &str, now: i64) -> Option<GitTicket> {
        let ticket: GitTicket = self.signed(GIT, origin, said)?;
        holds(ticket.expires_at, now).then_some(ticket)
    }

    fn signed<T: DeserializeOwned>(&self, purpose: &str, origin: &str, text: &str) -> Option<T> {
        let (payload, signature) = text.split_once('.')?;
        let signed = format!("{purpose}\n{origin}\n{payload}");
        hmac::verify(&self.key, signed.as_bytes(), &from_base64url(signature)?).ok()?;
        serde_json::from_slice(&from_base64url(payload)?).ok()
    }
}

fn holds(expires_at: i64, now: i64) -> bool {
    now < expires_at && expires_at <= now + LONGEST_SECONDS
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "a-secret-that-both-of-them-have-0";
    const ORIGIN: &str = "https://home.example.com";
    /// As `machinePass` in packages/machine-manager makes it, which has the
    /// same one in its tests.
    const PASS: &str = "eyJhY2NvdW50IjoiYWNjdF9hbm4iLCJtYWNoaW5lIjoibTEiLCJleHBpcmVzX2F0IjoxMDAwfQ.9BWosM4jTjUWKjwJirg15OIFlyzzbgoZ629Ns9Yh1mw@machine.invalid";

    fn read(address: &str, now: i64) -> Option<MachinePass> {
        Machines::new(SECRET, None)?.read(ORIGIN, address, now)
    }

    #[test]
    fn a_pass_of_the_manager_names_a_machine_and_its_person() {
        let pass = MachinePass {
            account: "acct_ann".into(),
            machine: "m1".into(),
            expires_at: 1000,
        };
        assert_eq!(read(PASS, 999), Some(pass));
    }

    #[test]
    fn any_other_address_is_no_pass() {
        assert_eq!(read(PASS, 1000), None, "it ran out");
        assert_eq!(
            read(PASS, 1000 - LONGEST_SECONDS - 1),
            None,
            "it holds too long"
        );
        let passes = Machines::new(SECRET, None).unwrap();
        assert_eq!(passes.read("https://work.example.com", PASS, 999), None);
        let other = Machines::new(&SECRET.replace('a', "b"), None).unwrap();
        assert_eq!(other.read(ORIGIN, PASS, 999), None);
        for changed in [
            "ann@example.com".to_owned(),
            "@machine.invalid".to_owned(),
            ".@machine.invalid".to_owned(),
            PASS.replacen('e', "f", 1),
            PASS.replace("machine.invalid", "example.com"),
        ] {
            assert_eq!(read(&changed, 999), None, "{changed}");
        }
        assert!(Machines::new("short", None).is_none());
    }
}
