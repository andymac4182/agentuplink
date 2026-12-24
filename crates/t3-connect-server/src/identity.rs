//! Who a caller is, and whether the operator lets them in.

use t3_connect_core::{
    base64url,
    error::{ApiError, AuthReason},
    host_request::address_digest,
    sha256,
};
use t3_connect_store::{Record, Store, StoreError};

use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::{
    clerk::Clerk,
    grants::Grants,
    tenant::{AccessSettings, ProviderSettings},
};

/// Accounts the relay named.  Clerk's own ids never look like this.
const ACCOUNT_PREFIX: &str = "acct_";
/// How old what Clerk's API said may be.
const CLERK_PERSON_SECONDS: i64 = 60 * 60;

/// A person as their provider last described them.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct Person {
    pub(crate) issuer: String,
    pub(crate) subject: String,
    /// Addresses the provider vouches for, in lower case.
    pub(crate) verified: Vec<String>,
    /// One it only passes on.
    #[serde(default)]
    pub(crate) unverified: Option<String>,
    pub(crate) email: Option<String>,
    pub(crate) name: Option<String>,
    pub(crate) picture: Option<String>,
    pub(crate) seen_at: i64,
}

impl Record for Person {
    const KIND: &'static str = "person";
}

pub(crate) struct Identity {
    store: Store,
    access: AccessSettings,
    /// The issuer whose people [`AccessSettings`] is about.
    issuer: Option<String>,
    /// Whether that issuer's unverified addresses count.
    trust_unverified: bool,
    grants: Grants,
    clerk: Option<Clerk>,
}

fn account(issuer: &str, subject: &str) -> String {
    let digest = sha256(format!("{}:{issuer}{subject}", issuer.len()).as_bytes());
    format!("{ACCOUNT_PREFIX}{}", base64url(&digest))
}

fn refused(reason: AuthReason) -> ApiError {
    ApiError::Auth(reason)
}

impl Identity {
    pub(crate) fn new(
        store: Store,
        access: AccessSettings,
        provider: Option<&ProviderSettings>,
        grants: Grants,
        clerk: Option<Clerk>,
    ) -> Self {
        Self {
            store,
            access,
            issuer: provider.map(|provider| provider.issuer.trim_end_matches('/').to_owned()),
            trust_unverified: provider.is_some_and(|provider| provider.trust_unverified_email),
            grants,
            clerk,
        }
    }

    pub(crate) fn grants(&self) -> &Grants {
        &self.grants
    }

    /// The account of a person.  It says which provider vouched, so the same
    /// subject at two providers is two accounts.
    pub(crate) fn account_of(&self, person: &Person) -> String {
        // T3 Code's own apps know a Clerk user by Clerk's id.
        if self
            .clerk
            .as_ref()
            .is_some_and(|clerk| clerk.settings.issuer == person.issuer)
        {
            return person.subject.clone();
        }
        account(&person.issuer, &person.subject)
    }

    /// The addresses that count as a person's under the present settings.
    pub(crate) fn addresses_of(&self, person: &Person) -> Vec<String> {
        let mut addresses = person.verified.clone();
        if self.trust_unverified && self.issuer.as_ref() == Some(&person.issuer) {
            addresses.extend(person.unverified.clone());
        }
        addresses
    }

    /// Whether the operator's settings let a person in.
    pub(crate) fn admits(&self, person: &Person) -> bool {
        let addresses = person.verified.iter().chain(&person.unverified);
        if self.access.blocks(&person.subject)
            || addresses.into_iter().any(|own| self.access.blocks(own))
        {
            return false;
        }
        let by_provider = self.issuer.as_ref() == Some(&person.issuer)
            && (self.access.any_user || self.access.subjects.contains(&person.subject));
        let known = self.issuer.as_ref() == Some(&person.issuer)
            || self
                .clerk
                .as_ref()
                .is_some_and(|clerk| clerk.settings.issuer == person.issuer);
        by_provider
            || (known && self.access.admits_address(&self.addresses_of(person)))
            || (self.admits_clerk_user(&person.subject)
                && self
                    .clerk
                    .as_ref()
                    .is_some_and(|clerk| clerk.settings.issuer == person.issuer))
    }

    fn admits_clerk_user(&self, subject: &str) -> bool {
        self.clerk.as_ref().is_some_and(|clerk| {
            clerk.settings.any_user || clerk.settings.users.iter().any(|user| user == subject)
        })
    }

    pub(crate) async fn person(&self, account: &str) -> Result<Option<Person>, StoreError> {
        self.store.read::<Person>(account).await
    }

    pub(crate) async fn remember(&self, account: &str, person: &Person) -> Result<(), StoreError> {
        self.store.save(account, person, None).await
    }

    /// Whether an account is let in now, however long ago it signed in.
    pub(crate) async fn is_allowed(&self, account: &str) -> Result<bool, StoreError> {
        if self.access.blocks(account) {
            return Ok(false);
        }
        // Clerk's people need no record when the operator named them.
        if !account.starts_with(ACCOUNT_PREFIX) && self.admits_clerk_user(account) {
            return Ok(true);
        }
        let person = self.person(account).await?;
        Ok(person.is_some_and(|person| self.admits(&person)))
    }

    async fn allowed(&self, account: String) -> Result<String, ApiError> {
        if self.is_allowed(&account).await? {
            return Ok(account);
        }
        // What an operator needs to add a Clerk user.
        tracing::warn!(
            "t3-connect: refused account {}: not let in by the tenant's settings",
            account.escape_debug()
        );
        Err(refused(AuthReason::NotAuthorized))
    }

    /// The account behind a bearer token of any kind.
    pub(crate) async fn authenticate(&self, token: &str) -> Result<String, ApiError> {
        if let Some(grant) = self.grants.by_access_token(token).await? {
            return self.allowed(grant.account).await;
        }
        let Some(clerk) = &self.clerk else {
            return Err(refused(AuthReason::InvalidBearer));
        };
        let subject = clerk.any_token(token).await?;
        self.clerk_account(clerk, subject).await
    }

    /// The account behind a token that an app may exchange for a DPoP access
    /// token.  A machine's may not be.
    pub(crate) async fn authenticate_app(
        &self,
        token: &str,
        client_id: &str,
    ) -> Result<String, ApiError> {
        if let Some(grant) = self.grants.by_access_token(token).await? {
            if !crate::signin::may_act_as(&grant.client_id, client_id) {
                return Err(refused(AuthReason::InvalidBearer));
            }
            return self.allowed(grant.account).await;
        }
        let Some(clerk) = &self.clerk else {
            return Err(refused(AuthReason::InvalidBearer));
        };
        let subject = clerk.session_token(token).await?;
        self.clerk_account(clerk, subject).await
    }

    async fn clerk_account(&self, clerk: &Clerk, subject: String) -> Result<String, ApiError> {
        if subject.is_empty() || subject.starts_with(ACCOUNT_PREFIX) {
            return Err(refused(AuthReason::InvalidBearer));
        }
        if clerk.has_api() {
            let known = self.person(&subject).await?;
            let oldest = Utc::now().timestamp() - CLERK_PERSON_SECONDS;
            if known.is_none_or(|known| known.seen_at < oldest) {
                match clerk.person(&subject).await {
                    Ok(person) => self.remember(&subject, &person).await?,
                    // What is known still decides.
                    Err(_) => tracing::warn!("t3-connect: Clerk's API does not answer"),
                }
            }
        }
        self.allowed(subject).await
    }

    /// Digests of the addresses that are proven to be an account's.
    pub(crate) async fn addresses(&self, account: &str) -> Result<Vec<String>, ApiError> {
        let person = self.person(account).await?;
        Ok(person
            .map(|person| self.addresses_of(&person))
            .unwrap_or_default()
            .iter()
            .map(|email| address_digest(email))
            .collect())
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
