//! Devices an organisation manages, and the one-time tokens that enroll them.
//!
//! One document per device says everything: which token may enroll it, and
//! which key did.  Two pointers lead to it, from a token's digest and from a
//! key's thumbprint.  A pointer alone proves nothing: every reader goes on to
//! the document and compares.  A key is one device's: enrolling it as another
//! takes it from the first in the same write.

use redis_transport::Request;
use serde::{Deserialize, Serialize};

use super::{ATTEMPTS, Batch, Loaded, Store, StoreError, encode};

/// The most devices one tenant can have.
pub const MAX_MANAGED_DEVICES: usize = 100_000;
/// Records asked for at once when all are listed.
const PAGE: usize = 500;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ManagedDevice {
    /// What the operator calls it.  Names differ in more than case.
    pub name: String,
    pub issued_at: i64,
    /// The newest token.  The device's key stays until it is used.
    token: Token,
    /// The key that is enrolled now.
    pub key: Option<EnrolledKey>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct Token {
    digest: String,
    expires_at: i64,
    spent: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct EnrolledKey {
    pub thumbprint: String,
    /// Who was signing in.
    pub account: String,
    pub enrolled_at: i64,
}

impl ManagedDevice {
    /// Until when the newest token waits to be used, if it does.
    pub fn waits_until(&self) -> Option<i64> {
        (!self.token.spent).then_some(self.token.expires_at)
    }
}

/// What came of showing a token.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EnrollOutcome {
    Enrolled,
    /// By this very key before: an answer was lost, or the person signs in
    /// again.
    Known,
    /// Never issued here, replaced by a newer one, or its device was removed.
    Unknown,
    Expired,
    /// By another key: the app was copied, restored or installed again.
    Used,
}

/// Decide on a token for a device.  Only `Enrolled` changes the device.
fn enroll(
    device: &mut ManagedDevice,
    digest: &str,
    thumbprint: &str,
    account: &str,
    now: i64,
) -> EnrollOutcome {
    if device.token.digest != digest {
        return EnrollOutcome::Unknown;
    }
    if device.token.spent {
        let own = device
            .key
            .as_ref()
            .is_some_and(|key| key.thumbprint == thumbprint);
        return if own {
            EnrollOutcome::Known
        } else {
            EnrollOutcome::Used
        };
    }
    if device.token.expires_at <= now {
        return EnrollOutcome::Expired;
    }
    device.token.spent = true;
    device.key = Some(EnrolledKey {
        thumbprint: thumbprint.to_owned(),
        account: account.to_owned(),
        enrolled_at: now,
    });
    EnrollOutcome::Enrolled
}

/// One spelling of a device's name.
fn spelling(name: &str) -> String {
    name.to_lowercase()
}

impl Store {
    fn managed_device_key(&self, name: &str) -> String {
        self.key("managed-device", &[&spelling(name)])
    }

    fn managed_token_key(&self, digest: &str) -> String {
        self.key("managed-token", &[digest])
    }

    fn managed_key_key(&self, thumbprint: &str) -> String {
        self.key("managed-key", &[thumbprint])
    }

    fn managed_names(&self) -> String {
        self.singleton("managed-devices")
    }

    /// The device a pointer leads to, with what it was read as.
    async fn managed_device_behind(
        &self,
        pointer: &str,
    ) -> Result<Option<(String, Loaded<ManagedDevice>, ManagedDevice)>, StoreError> {
        let name = self.load::<String>(pointer, "managed pointer").await?.value;
        let Some(name) = name else {
            return Ok(None);
        };
        let key = self.managed_device_key(&name);
        let loaded = self.load::<ManagedDevice>(&key, "managed device").await?;
        let device = loaded.value.clone();
        Ok(device.map(|device| (key, loaded, device)))
    }

    /// Give a device, new or known, a token of this digest in place of the one
    /// before.  A key that is enrolled stays until the new token is used, so
    /// issuing again never cuts off a device that works.  `false` when there
    /// is no room for another device.
    pub async fn issue_managed_token(
        &self,
        name: &str,
        digest: &str,
        expires_at: i64,
        now: i64,
    ) -> Result<bool, StoreError> {
        let key = self.managed_device_key(name);
        for _ in 0..ATTEMPTS {
            let loaded = self.load::<ManagedDevice>(&key, "managed device").await?;
            let mut batch = Batch::default();
            batch.unchanged(&key, &loaded);
            if let Some(before) = &loaded.value {
                batch.delete(&self.managed_token_key(&before.token.digest));
            } else {
                let known: usize = self
                    .query_read(Request::new("SCARD").arg(self.managed_names()))
                    .await?;
                if known >= MAX_MANAGED_DEVICES {
                    return Ok(false);
                }
            }
            let device = ManagedDevice {
                name: name.to_owned(),
                issued_at: now,
                token: Token {
                    digest: digest.to_owned(),
                    expires_at,
                    spent: false,
                },
                key: loaded.value.as_ref().and_then(|before| before.key.clone()),
            };
            batch.set(&key, &encode(&device)?);
            batch.set(&self.managed_token_key(digest), &encode(&name)?);
            batch.add_member(&self.managed_names(), &spelling(name));
            if self.commit(batch).await? {
                return Ok(true);
            }
        }
        Err(StoreError::Contended)
    }

    /// Spend a token on a key.  Of two keys that show one token at once, one
    /// gets it.  Returns the device's name with an outcome that has one.
    pub async fn enroll_managed_device(
        &self,
        digest: &str,
        thumbprint: &str,
        account: &str,
        now: i64,
    ) -> Result<(EnrollOutcome, Option<String>), StoreError> {
        for _ in 0..ATTEMPTS {
            let found = self
                .managed_device_behind(&self.managed_token_key(digest))
                .await?;
            let Some((key, loaded, mut device)) = found else {
                return Ok((EnrollOutcome::Unknown, None));
            };
            let before = device.key.clone();
            let outcome = enroll(&mut device, digest, thumbprint, account, now);
            if outcome != EnrollOutcome::Enrolled {
                return Ok((outcome, Some(device.name)));
            }
            let mut batch = Batch::default();
            batch.unchanged(&key, &loaded);
            batch.set(&key, &encode(&device)?);
            // The key may be another device's until now.
            let pointer = self.managed_key_key(thumbprint);
            let leads_to = self.load::<String>(&pointer, "managed pointer").await?;
            batch.unchanged(&pointer, &leads_to);
            if let Some(name) = &leads_to.value {
                let other_key = self.managed_device_key(name);
                if other_key != key {
                    let other = self
                        .load::<ManagedDevice>(&other_key, "managed device")
                        .await?;
                    batch.unchanged(&other_key, &other);
                    if let Some(mut other) = other.value {
                        other.key = None;
                        batch.set(&other_key, &encode(&other)?);
                    }
                }
            }
            if let Some(before) = before {
                batch.delete(&self.managed_key_key(&before.thumbprint));
            }
            // After the deletion: the same key may enroll again.
            batch.set(&pointer, &encode(&device.name)?);
            if self.commit(batch).await? {
                return Ok((outcome, Some(device.name)));
            }
        }
        Err(StoreError::Contended)
    }

    /// Whether a key is the one a managed device enrolled with.
    pub async fn is_managed_key(&self, thumbprint: &str) -> Result<bool, StoreError> {
        let found = self
            .managed_device_behind(&self.managed_key_key(thumbprint))
            .await?;
        Ok(found.is_some_and(|(_, _, device)| {
            device
                .key
                .is_some_and(|enrolled| enrolled.thumbprint == thumbprint)
        }))
    }

    /// Forget a device, its token and its key.  Returns it as it was.
    pub async fn remove_managed_device(
        &self,
        name: &str,
    ) -> Result<Option<ManagedDevice>, StoreError> {
        let key = self.managed_device_key(name);
        for _ in 0..ATTEMPTS {
            let loaded = self.load::<ManagedDevice>(&key, "managed device").await?;
            let Some(device) = loaded.value.clone() else {
                return Ok(None);
            };
            let mut batch = Batch::default();
            batch.unchanged(&key, &loaded);
            batch.delete(&key);
            batch.delete(&self.managed_token_key(&device.token.digest));
            if let Some(enrolled) = &device.key {
                batch.delete(&self.managed_key_key(&enrolled.thumbprint));
            }
            batch.remove_member(&self.managed_names(), &spelling(name));
            if self.commit(batch).await? {
                return Ok(Some(device));
            }
        }
        Err(StoreError::Contended)
    }

    /// Every managed device, by name.
    pub async fn managed_devices(&self) -> Result<Vec<ManagedDevice>, StoreError> {
        let mut names: Vec<String> = self
            .query_read(Request::new("SMEMBERS").arg(self.managed_names()))
            .await?;
        names.sort();
        let mut devices = Vec::with_capacity(names.len());
        for page in names.chunks(PAGE) {
            let keys = page
                .iter()
                .map(|name| self.managed_device_key(name))
                .collect::<Vec<_>>();
            let records: Vec<Option<String>> =
                self.query_read(Request::new("MGET").args(keys)).await?;
            for record in records.into_iter().flatten() {
                devices.push(
                    serde_json::from_str(&record)
                        .map_err(|_| StoreError::Corrupt("managed device"))?,
                );
            }
        }
        Ok(devices)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device() -> ManagedDevice {
        ManagedDevice {
            name: "phone-1".into(),
            issued_at: 0,
            token: Token {
                digest: "token".into(),
                expires_at: 100,
                spent: false,
            },
            key: None,
        }
    }

    #[test]
    fn a_token_enrolls_one_key_once() {
        let mut device = device();
        let mut show = |token, key, now| enroll(&mut device, token, key, "ann", now);
        assert_eq!(show("other", "a", 1), EnrollOutcome::Unknown);
        assert_eq!(show("token", "a", 100), EnrollOutcome::Expired);
        assert_eq!(show("token", "a", 99), EnrollOutcome::Enrolled);
        // Again and later by the same key, never by another.
        assert_eq!(show("token", "a", 1_000), EnrollOutcome::Known);
        assert_eq!(show("token", "b", 99), EnrollOutcome::Used);
        assert_eq!(device.key.expect("enrolled").thumbprint, "a");
    }

    #[test]
    fn a_refused_token_changes_nothing() {
        for (token, now) in [("other", 1), ("token", 100)] {
            let mut shown = device();
            enroll(&mut shown, token, "a", "ann", now);
            assert_eq!(shown, device());
        }
    }
}
