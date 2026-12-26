//! Passes that let a cloud machine join a person's account, once.
//!
//! The machine manager makes one for each machine it starts, and shares a
//! secret with the relay instead of asking it.  A pass has the form of an
//! email address, so that a program which asks an address for approval can
//! show it unchanged.  `.invalid` never is a real domain.

use std::path::Path;

use aws_lc_rs::hmac;
use serde::Deserialize;

use crate::digest::from_base64url;

const DOMAIN: &str = "@machine.invalid";
const PURPOSE: &str = "agentuplink-machine-pass-v1";
/// The manager gives them an hour.
const LONGEST_SECONDS: i64 = 24 * 60 * 60;
const MIN_SECRET: usize = 32;

/// Which machine may join, and whose it is.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct MachinePass {
    pub account: String,
    pub machine: String,
    pub expires_at: i64,
}

pub struct MachinePasses(hmac::Key);

impl MachinePasses {
    /// # Errors
    /// A file that cannot be read or holds too little.
    pub fn load(file: &Path) -> Result<Self, String> {
        let secret = std::fs::read_to_string(file)
            .map(zeroize::Zeroizing::new)
            .map_err(|error| format!("{}: {error}", file.display()))?;
        Self::new(secret.trim())
            .ok_or_else(|| format!("{}: needs at least {MIN_SECRET} characters", file.display()))
    }

    fn new(secret: &str) -> Option<Self> {
        (secret.len() >= MIN_SECRET)
            .then(|| Self(hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes())))
    }

    /// The pass in an address, if this manager made it for the tenant at
    /// `origin` and it still holds.  Whether it was used is for the caller.
    #[must_use]
    pub fn read(&self, origin: &str, address: &str, now: i64) -> Option<MachinePass> {
        let (payload, signature) = address.strip_suffix(DOMAIN)?.split_once('.')?;
        let signed = format!("{PURPOSE}\n{origin}\n{payload}");
        hmac::verify(&self.0, signed.as_bytes(), &from_base64url(signature)?).ok()?;
        let pass: MachinePass = serde_json::from_slice(&from_base64url(payload)?).ok()?;
        (now < pass.expires_at && pass.expires_at <= now + LONGEST_SECONDS).then_some(pass)
    }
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
        MachinePasses::new(SECRET)?.read(ORIGIN, address, now)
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
        let passes = MachinePasses::new(SECRET).unwrap();
        assert_eq!(passes.read("https://work.example.com", PASS, 999), None);
        let other = MachinePasses::new(&SECRET.replace('a', "b")).unwrap();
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
        assert!(MachinePasses::new("short").is_none());
    }
}
