//! Who a caller is, and whether the operator lets them in.

use std::sync::Arc;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use tunnel_catalog::CatalogError;

use crate::{
    adapter::ForeignPeople,
    digest::{base64url, sha256},
    grants::{Grant, Grants},
    passkeys,
    settings::{AccessSettings, TenantSettings},
    store::{Record, Store, StoreError},
};

/// Accounts the relay named.  A foreign issuer's own ids may not look like
/// this.
const ACCOUNT_PREFIX: &str = "acct_";
/// How old what a foreign issuer said may be.
const FOREIGN_PERSON_SECONDS: i64 = 60 * 60;

/// Why nobody gets in with what they showed, or not now.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AccessError {
    /// Not a credential of this tenant's, or not any more.
    Invalid,
    /// Known, and not let in.
    NotAuthorized,
    /// Another issuer does not answer.
    Upstream,
    Store,
    Internal,
}

impl std::fmt::Display for AccessError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Invalid => "the credential is not valid",
            Self::NotAuthorized => "the account is not let in",
            Self::Upstream => "the issuer does not answer",
            Self::Store => "Redis failed",
            Self::Internal => "internal error",
        })
    }
}

impl std::error::Error for AccessError {}

/// The cause goes to the log and nowhere else.
impl From<StoreError> for AccessError {
    fn from(error: StoreError) -> Self {
        tracing::warn!("public: {error}");
        Self::Store
    }
}

impl From<CatalogError> for AccessError {
    fn from(error: CatalogError) -> Self {
        tracing::warn!("public: relay catalog: {error}");
        Self::Store
    }
}

/// A person as their provider last described them.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Person {
    pub issuer: String,
    pub subject: String,
    /// Addresses the provider vouches for, in lower case.
    pub verified: Vec<String>,
    /// One it only passes on.
    #[serde(default)]
    pub unverified: Option<String>,
    pub email: Option<String>,
    pub name: Option<String>,
    pub picture: Option<String>,
    pub seen_at: i64,
    /// Sign-ins up to here are over.
    #[serde(default)]
    pub signed_out_at: i64,
}

impl Record for Person {
    const KIND: &'static str = "person";
}

pub struct Identity {
    store: Store,
    access: AccessSettings,
    /// The issuer whose people [`AccessSettings`] is about.
    issuer: Option<String>,
    /// Whether that issuer's unverified addresses count.
    trust_unverified: bool,
    /// Whether people the relay knows by itself count.
    passkeys: bool,
    grants: Grants,
    foreign: Option<Arc<dyn ForeignPeople>>,
}

fn account(issuer: &str, subject: &str) -> String {
    let digest = sha256(format!("{}:{issuer}{subject}", issuer.len()).as_bytes());
    format!("{ACCOUNT_PREFIX}{}", base64url(&digest))
}

impl Identity {
    pub fn new(
        store: Store,
        settings: &TenantSettings,
        grants: Grants,
        foreign: Option<Arc<dyn ForeignPeople>>,
    ) -> Self {
        let provider = settings.provider.as_ref();
        Self {
            store,
            access: settings.access.clone(),
            passkeys: settings.passkeys.is_some(),
            issuer: provider.map(|provider| provider.issuer.trim_end_matches('/').to_owned()),
            trust_unverified: provider.is_some_and(|provider| provider.trust_unverified_email),
            grants,
            foreign,
        }
    }

    pub fn grants(&self) -> &Grants {
        &self.grants
    }

    /// The account of a person.  It says which provider vouched, so the same
    /// subject at two providers is two accounts.
    pub fn account_of(&self, person: &Person) -> String {
        // Its own apps know such a person by the issuer's id.
        if self.is_foreign(person) {
            return person.subject.clone();
        }
        if person.issuer == passkeys::ISSUER {
            return passkeys::account(&person.subject);
        }
        account(&person.issuer, &person.subject)
    }

    fn is_foreign(&self, person: &Person) -> bool {
        let foreign = self.foreign.as_ref();
        foreign.is_some_and(|foreign| foreign.issuer() == person.issuer)
    }

    /// The addresses that count as a person's under the present settings.
    pub fn addresses_of(&self, person: &Person) -> Vec<String> {
        let mut addresses = person.verified.clone();
        if self.trust_unverified && self.issuer.as_ref() == Some(&person.issuer) {
            addresses.extend(person.unverified.clone());
        }
        addresses
    }

    /// Whether the operator's settings let a person in.
    pub fn admits(&self, person: &Person) -> bool {
        let addresses = person.verified.iter().chain(&person.unverified);
        if self.access.blocks(&person.subject)
            || addresses.into_iter().any(|own| self.access.blocks(own))
        {
            return false;
        }
        if person.issuer == passkeys::ISSUER {
            // Being there is what lets them in.
            let named = |name: &String| self.access.blocks_name(name);
            return self.passkeys && !person.name.as_ref().is_some_and(named);
        }
        let by_provider = self.issuer.as_ref() == Some(&person.issuer)
            && (self.access.any_user || self.access.subjects.contains(&person.subject));
        let foreign = self.is_foreign(person);
        by_provider
            || ((self.issuer.as_ref() == Some(&person.issuer) || foreign)
                && self.access.admits_address(&self.addresses_of(person)))
            || (foreign && self.admits_foreign(&person.subject))
    }

    fn admits_foreign(&self, subject: &str) -> bool {
        let foreign = self.foreign.as_ref();
        foreign.is_some_and(|foreign| foreign.admits(subject))
    }

    /// Whether the settings let a person in who signed in at that time.
    fn admits_since(&self, person: &Person, signed_in_at: i64) -> bool {
        self.admits(person) && signed_in_at > person.signed_out_at
    }

    pub async fn person(&self, account: &str) -> Result<Option<Person>, StoreError> {
        if let Some(id) = passkeys::person_of(account) {
            let member = passkeys::member(&self.store, id).await?;
            return Ok(member.map(|member| member.person(id)));
        }
        self.store.read::<Person>(account).await
    }

    /// The person behind a sign-in, if they are still let in.
    pub async fn person_behind(&self, grant: &Grant) -> Result<Option<Person>, StoreError> {
        let person = self.person(&grant.account).await?;
        Ok(person.filter(|person| self.admits_since(person, grant.created_at)))
    }

    /// Whether a person who signed in just before is still let in.
    pub async fn still_admits(
        &self,
        person: &Person,
        signed_in_at: i64,
    ) -> Result<bool, StoreError> {
        if person.issuer != passkeys::ISSUER {
            return Ok(self.admits(person));
        }
        let now = self.person(&self.account_of(person)).await?;
        Ok(now.is_some_and(|now| self.admits_since(&now, signed_in_at)))
    }

    /// Keep what a provider said about a person.  The relay's own people have
    /// a record already, and only an operator makes one.
    pub async fn remember(&self, account: &str, person: &Person) -> Result<(), StoreError> {
        if person.issuer == passkeys::ISSUER {
            return Ok(());
        }
        self.store.save(account, person, None).await
    }

    /// Whether an account is let in now, however long ago it signed in.
    pub async fn is_allowed(&self, account: &str) -> Result<bool, StoreError> {
        self.is_allowed_since(account, i64::MAX).await
    }

    /// Whether something an account was given at that time still counts.
    pub async fn is_allowed_since(&self, account: &str, given_at: i64) -> Result<bool, StoreError> {
        if self.access.blocks(account) {
            return Ok(false);
        }
        // A foreign issuer's people need no record when the operator named them.
        if !account.starts_with(ACCOUNT_PREFIX) && self.admits_foreign(account) {
            return Ok(true);
        }
        let person = self.person(account).await?;
        Ok(person.is_some_and(|person| self.admits_since(&person, given_at)))
    }

    async fn allowed(&self, account: String, signed_in_at: i64) -> Result<String, AccessError> {
        if self.is_allowed_since(&account, signed_in_at).await? {
            return Ok(account);
        }
        // What an operator needs to add a foreign person.
        tracing::warn!(
            "public: refused account {}: not let in by the tenant's settings",
            account.escape_debug()
        );
        Err(AccessError::NotAuthorized)
    }

    /// The account behind a bearer token of any kind.
    ///
    /// # Errors
    /// Whoever is not let in, and what does not answer.
    pub async fn authenticate(&self, token: &str) -> Result<String, AccessError> {
        self.account_behind(token, false, |_| true).await
    }

    /// The account behind a token that an app holds.  `may` says which of the
    /// tenant's own sign-ins count, by their client.
    ///
    /// # Errors
    /// As [`Self::authenticate`].
    pub async fn authenticate_app(
        &self,
        token: &str,
        may: impl Fn(&str) -> bool,
    ) -> Result<String, AccessError> {
        self.account_behind(token, true, may).await
    }

    async fn account_behind(
        &self,
        token: &str,
        app: bool,
        may: impl Fn(&str) -> bool,
    ) -> Result<String, AccessError> {
        if let Some(grant) = self.grants.by_access_token(token).await? {
            if !may(&grant.client_id) {
                return Err(AccessError::Invalid);
            }
            return self.allowed(grant.account, grant.created_at).await;
        }
        let foreign = self.foreign.as_ref().ok_or(AccessError::Invalid)?;
        let subject = foreign.subject(token, app).await?;
        if subject.is_empty() || subject.starts_with(ACCOUNT_PREFIX) {
            return Err(AccessError::Invalid);
        }
        if foreign.knows_people() {
            let known = self.person(&subject).await?;
            let oldest = Utc::now().timestamp() - FOREIGN_PERSON_SECONDS;
            if known.is_none_or(|known| known.seen_at < oldest) {
                match foreign.person(&subject).await {
                    Ok(person) => self.remember(&subject, &person).await?,
                    // What is known still decides.
                    Err(_) => tracing::warn!("public: {} does not answer", foreign.issuer()),
                }
            }
        }
        self.allowed(subject, i64::MAX).await
    }

    /// The mail addresses that are proven to be an account's.
    pub async fn addresses(&self, account: &str) -> Result<Vec<String>, AccessError> {
        let person = self.person(account).await?;
        Ok(person
            .map(|person| self.addresses_of(&person))
            .unwrap_or_default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_person_is_one_account_per_provider() {
        assert_ne!(
            account("https://a.test", "1"),
            account("https://b.test", "1")
        );
        assert_ne!(
            account("https://a.test", "/x1"),
            account("https://a.test/x", "1")
        );
    }
}
