//! Caller authentication for hosts with their own trust boundary.
//!
//! A verifier selects exactly one provider. The provider proves a subject,
//! scopes and expiry. Only the catalog can select the tenant, membership,
//! service grant and owner. See `docs/caller-authentication.md`.

use std::{collections::BTreeSet, future::Future, sync::Arc};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256};

use crate::{OidcError, OidcVerifier, ValidatedClaims, types::valid_principal_identity};

const DELEGATED: &str = "delegated-v1:";
const LOCAL: &str = "local-request-v1.";

/// The relay accepts both the default OIDC verifier and host authenticators
/// through the same interface. Existing OIDC constructors are unchanged.
pub type CallerVerifier = OidcVerifier;

/// A trusted, bounded, in-memory bearer verifier. A peer owner checks the
/// verified caller against its policies and the catalog. A provider must
/// verify authenticity, issuer, audience,
/// time bounds and revocation before returning a result. Reject on any
/// failure. Never block or perform I/O here. Use [`RequestCredentials`] to
/// integrate asynchronous authentication at an embedded host instead.
pub trait CallerAuthenticator: Send + Sync + 'static {
    /// The token excludes the scheme. Do not record or echo its contents.
    fn verify(&self, token: &str, issuer: &str, audience: &str) -> Option<VerifiedCaller>;
}

/// A provider's output, before authorization. No tenant or grant can be set.
/// Use distinct issuer namespaces for different trust domains or actor types.
/// Deliberately lacks Debug, Display and serialization.
#[derive(Clone)]
pub struct VerifiedCaller {
    actor: String,
    delegated_user: Option<String>,
    scopes: BTreeSet<String>,
    expires_at: DateTime<Utc>,
}

impl VerifiedCaller {
    /// For delegation, supply the intersection of authenticating and delegated
    /// permissions and the earliest expiry of all credentials.
    pub fn new(
        actor: impl Into<String>,
        scopes: impl IntoIterator<Item = String>,
        expires_at: DateTime<Utc>,
    ) -> Self {
        Self {
            actor: actor.into(),
            delegated_user: None,
            scopes: scopes.into_iter().collect(),
            expires_at,
        }
    }

    /// Bind this actor to a specific user. This never falls back to the
    /// actor's or user's independent catalog identity.
    #[must_use]
    pub fn on_behalf_of(mut self, user: impl Into<String>) -> Self {
        self.delegated_user = Some(user.into());
        self
    }

    /// Exact subject to provision under the configured issuer. Delegation
    /// uses length-prefixed inputs in a reserved namespace so that neither
    /// delimiter collisions nor a direct subject can alias the pair.
    pub fn catalog_subject(&self) -> Result<String, OidcError> {
        let valid = |s: &str| valid_principal_identity("caller", s) && s.trim() == s;
        if !valid(&self.actor) || self.actor.starts_with(DELEGATED) {
            return Err(OidcError::ClaimsRejected);
        }
        let Some(user) = &self.delegated_user else {
            return Ok(self.actor.clone());
        };
        if !valid(user) {
            return Err(OidcError::ClaimsRejected);
        }
        let mut hash = Sha256::new();
        for part in [&self.actor, user] {
            hash.update((part.len() as u64).to_be_bytes());
            hash.update(part.as_bytes());
        }
        Ok(format!(
            "{DELEGATED}{}",
            URL_SAFE_NO_PAD.encode(hash.finalize())
        ))
    }

    pub(crate) fn claims(self, issuer: &str) -> Result<ValidatedClaims, OidcError> {
        if self.expires_at <= Utc::now()
            || self.scopes.len() > 256
            || self.scopes.iter().any(|scope| {
                scope.is_empty()
                    || scope.len() > 256
                    || !scope
                        .bytes()
                        .all(|b| b.is_ascii_graphic() && b != b'"' && b != b'\\')
            })
        {
            return Err(OidcError::ClaimsRejected);
        }
        Ok(ValidatedClaims {
            issuer: issuer.to_owned(),
            subject: self.catalog_subject()?,
            scopes: self.scopes,
            expires_at: self.expires_at,
        })
    }
}

struct ActiveRequest {
    provider: Arc<()>,
    handle: String,
    caller: VerifiedCaller,
}

tokio::task_local! {
    static REQUEST: ActiveRequest;
}

/// An embedded host's capability to dispatch a previously authenticated
/// request. The handle is usable only while polling this request's future
/// and only with the paired verifier. Cancellation drops the context. No
/// global credential cache or signing key is needed.
#[derive(Clone)]
pub struct RequestCredentials(Arc<()>);

impl RequestCredentials {
    /// Create an isolated local provider. Only code with the returned
    /// capability can establish a caller for this verifier.
    pub fn new(
        issuer: impl Into<String>,
        audience: impl Into<String>,
    ) -> Result<(Self, CallerVerifier), OidcError> {
        let credentials = Self(Arc::new(()));
        let verifier = CallerVerifier::from_authenticator(
            issuer,
            audience,
            RequestProvider(Arc::clone(&credentials.0)),
        )?;
        Ok((credentials, verifier))
    }

    /// After verifying and stripping all external credentials, use the
    /// supplied Authorization value for the one inner request. Do not spawn
    /// the dispatch in another task. A cloned handle is useless outside this
    /// scope, including on another relay.
    pub async fn dispatch<F, T>(
        &self,
        caller: VerifiedCaller,
        serve: impl FnOnce(String) -> F,
    ) -> Result<T, OidcError>
    where
        F: Future<Output = T>,
    {
        let mut bytes = [0_u8; 24];
        SystemRandom::new()
            .fill(&mut bytes)
            .map_err(|_| OidcError::InvalidToken)?;
        let handle = format!("{LOCAL}{}", URL_SAFE_NO_PAD.encode(bytes));
        let authorization = format!("Bearer {handle}");
        let request = ActiveRequest {
            provider: Arc::clone(&self.0),
            handle,
            caller,
        };
        Ok(REQUEST
            .scope(request, async move { serve(authorization).await })
            .await)
    }
}

struct RequestProvider(Arc<()>);

impl CallerAuthenticator for RequestProvider {
    fn verify(&self, token: &str, _: &str, _: &str) -> Option<VerifiedCaller> {
        REQUEST
            .try_with(|request| {
                (Arc::ptr_eq(&self.0, &request.provider) && request.handle == token)
                    .then(|| request.caller.clone())
            })
            .ok()
            .flatten()
    }
}

/// A request-local handle cannot be verified by a remote owner. Reject it
/// before constructing an outbound peer envelope.
#[must_use]
pub fn is_request_credential(token: &str) -> bool {
    token.starts_with(LOCAL)
}

/// Whether polling is inside an embedded host's local-only request scope.
#[doc(hidden)]
#[must_use]
pub fn has_request_credentials() -> bool {
    REQUEST.try_with(|_| ()).is_ok()
}
