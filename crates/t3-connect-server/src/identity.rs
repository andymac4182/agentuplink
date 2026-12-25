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
    grants::{Grant, Grants},
    passkeys,
    tenant::{AccessSettings, TenantSettings},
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
    /// Sign-ins up to here are over.
    #[serde(default)]
    pub(crate) signed_out_at: i64,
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
    /// Whether people the relay knows by itself count.
    passkeys: bool,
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
        settings: &TenantSettings,
        grants: Grants,
        clerk: Option<Clerk>,
    ) -> Self {
        let provider = settings.provider.as_ref();
        Self {
            store,
            access: settings.access.clone(),
            passkeys: settings.passkeys.is_some(),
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
        if person.issuer == passkeys::ISSUER {
            return passkeys::account(&person.subject);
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
        if person.issuer == passkeys::ISSUER {
            // Being there is what lets them in.
            let named = |name: &String| self.access.blocks_name(name);
            return self.passkeys && !person.name.as_ref().is_some_and(named);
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

    /// Whether the settings let a person in who signed in at that time.
    fn admits_since(&self, person: &Person, signed_in_at: i64) -> bool {
        self.admits(person) && signed_in_at > person.signed_out_at
    }

    pub(crate) async fn person(&self, account: &str) -> Result<Option<Person>, StoreError> {
        if let Some(id) = passkeys::person_of(account) {
            let member = passkeys::member(&self.store, id).await?;
            return Ok(member.map(|member| member.person(id)));
        }
        self.store.read::<Person>(account).await
    }

    /// The person behind a sign-in, if they are still let in.
    pub(crate) async fn person_behind(&self, grant: &Grant) -> Result<Option<Person>, StoreError> {
        let person = self.person(&grant.account).await?;
        Ok(person.filter(|person| self.admits_since(person, grant.created_at)))
    }

    /// Whether a person who signed in just before is still let in.
    pub(crate) async fn still_admits(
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
    pub(crate) async fn remember(&self, account: &str, person: &Person) -> Result<(), StoreError> {
        if person.issuer == passkeys::ISSUER {
            return Ok(());
        }
        self.store.save(account, person, None).await
    }

    /// Whether an account is let in now, however long ago it signed in.
    pub(crate) async fn is_allowed(&self, account: &str) -> Result<bool, StoreError> {
        self.is_allowed_since(account, i64::MAX).await
    }

    /// Whether something an account was given at that time still counts.
    pub(crate) async fn is_allowed_since(
        &self,
        account: &str,
        given_at: i64,
    ) -> Result<bool, StoreError> {
        if self.access.blocks(account) {
            return Ok(false);
        }
        // Clerk's people need no record when the operator named them.
        if !account.starts_with(ACCOUNT_PREFIX) && self.admits_clerk_user(account) {
            return Ok(true);
        }
        let person = self.person(account).await?;
        Ok(person.is_some_and(|person| self.admits_since(&person, given_at)))
    }

    async fn allowed(&self, account: String, signed_in_at: i64) -> Result<String, ApiError> {
        if self.is_allowed_since(&account, signed_in_at).await? {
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
            return self.allowed(grant.account, grant.created_at).await;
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
            return self.allowed(grant.account, grant.created_at).await;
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
        self.allowed(subject, i64::MAX).await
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
