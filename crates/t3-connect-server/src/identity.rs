//! Who a signed-in user is.
//!
//! T3 Code signs in with Clerk, and its session and OAuth tokens are RS256
//! JWTs of an ordinary OpenID issuer, so this checks them as such.  Which
//! accounts may use the server is the operator's list, not the provider's.

use std::sync::Arc;

use bytes::Bytes;
use chrono::Utc;
use http::Request;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, jwk::JwkSet};
use serde::Deserialize;
use serde_json::json;
use t3_connect_core::{
    error::{ApiError, AuthReason},
    host_request::address_digest,
};
use tokio::{
    sync::{Semaphore, watch},
    time::Instant,
};
use zeroize::Zeroizing;

use crate::{
    config::IdentityConfig,
    https::{FetchError, HttpsClient},
};

const KEYS_TTL: std::time::Duration = std::time::Duration::from_secs(60 * 60);
/// The least time between two fetches.
const FETCH_INTERVAL: std::time::Duration = std::time::Duration::from_secs(30);
const LEEWAY_SECONDS: u64 = 5;
const CLERK_API: &str = "https://api.clerk.com";
/// Clerk's marks for a session token and a templated session token.
const SESSION_CATEGORIES: [&str; 2] = ["cl_B7d4PD111AAA", "cl_B7d4PD222AAA"];

/// A stored key set and when it was fetched.
#[derive(Clone, Debug)]
struct Fetched {
    keys: Arc<JwkSet>,
    at: Instant,
}

pub(crate) struct Identity {
    config: IdentityConfig,
    clerk_secret: Option<Zeroizing<String>>,
    client: HttpsClient,
    keys: watch::Sender<Option<Fetched>>,
    /// One fetch at a time, and when the last one began.
    fetching: Semaphore,
    tried: watch::Sender<Option<Instant>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Kind {
    Session,
    OAuth,
}

#[derive(Debug, Deserialize)]
struct Claims {
    sub: String,
    #[serde(default)]
    iat: Option<i64>,
    /// The OAuth client, on access tokens.
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    azp: Option<String>,
}

#[derive(Deserialize)]
struct HeaderCategory {
    #[serde(default)]
    cat: Option<String>,
}

impl Identity {
    pub(crate) fn new(
        config: IdentityConfig,
        clerk_secret: Option<Zeroizing<String>>,
        client: HttpsClient,
    ) -> Self {
        Self {
            config,
            clerk_secret,
            client,
            keys: watch::Sender::new(None),
            fetching: Semaphore::new(1),
            tried: watch::Sender::new(None),
        }
    }

    /// The user behind a bearer token of either kind.
    pub(crate) async fn authenticate(&self, token: &str) -> Result<String, ApiError> {
        if token.starts_with("oat_") {
            return self.allowed(self.opaque_token(token).await?);
        }
        let header = jsonwebtoken::decode_header(token).map_err(|_| invalid())?;
        let kind = match header.typ.as_deref() {
            Some("at+jwt" | "application/at+jwt") => Kind::OAuth,
            Some("JWT") | None => Kind::Session,
            Some(_) => return Err(invalid()),
        };
        self.jwt(token, &header, kind).await
    }

    /// The user behind a session token.  Only these may be exchanged for a
    /// DPoP access token.
    pub(crate) async fn authenticate_session(&self, token: &str) -> Result<String, ApiError> {
        let header = jsonwebtoken::decode_header(token).map_err(|_| invalid())?;
        if !matches!(header.typ.as_deref(), Some("JWT") | None) {
            return Err(invalid());
        }
        self.jwt(token, &header, Kind::Session).await
    }

    async fn jwt(
        &self,
        token: &str,
        header: &jsonwebtoken::Header,
        kind: Kind,
    ) -> Result<String, ApiError> {
        let key_id = header.kid.as_deref().ok_or_else(invalid)?;
        let keys = self.keys_with(key_id).await?;
        let key = keys.find(key_id).ok_or_else(invalid)?;
        let key = DecodingKey::from_jwk(key).map_err(|_| invalid())?;
        let mut validation = Validation::new(Algorithm::RS256);
        validation.leeway = LEEWAY_SECONDS;
        validation.validate_nbf = true;
        validation.set_required_spec_claims(&["exp", "iss", "sub"]);
        validation.set_issuer(&[&self.config.issuer]);
        match kind {
            Kind::Session => {
                validation.set_audience(&[&self.config.audience]);
                validation.set_required_spec_claims(&["exp", "iss", "sub", "aud"]);
            }
            Kind::OAuth => validation.validate_aud = false,
        }
        let claims = jsonwebtoken::decode::<Claims>(token, &key, &validation)
            .map_err(|_| invalid())?
            .claims;
        let latest = Utc::now().timestamp() + i64::try_from(LEEWAY_SECONDS).unwrap_or(0);
        if claims.iat.is_some_and(|iat| iat > latest) {
            return Err(invalid());
        }
        match kind {
            // Clerk signs every kind of token with the same keys, and this
            // header says what a token is for.  Other issuers have none.
            Kind::Session => {
                if category(token)
                    .is_some_and(|category| !SESSION_CATEGORIES.contains(&category.as_str()))
                {
                    return Err(invalid());
                }
            }
            Kind::OAuth => {
                let client = claims.client_id.or(claims.azp);
                if claims.sub.starts_with("mch_")
                    || !client.is_some_and(|id| self.config.oauth_client_ids.contains(&id))
                {
                    return Err(invalid());
                }
            }
        }
        self.allowed(claims.sub)
    }

    /// Clerk's opaque OAuth tokens can only be checked with its API.
    async fn opaque_token(&self, token: &str) -> Result<String, ApiError> {
        #[derive(Deserialize)]
        struct Verified {
            subject: String,
            #[serde(default)]
            client_id: Option<String>,
            #[serde(default)]
            revoked: bool,
            #[serde(default)]
            expired: bool,
        }
        let secret = self.clerk_secret.as_ref().ok_or_else(invalid)?;
        let request = Request::builder()
            .method("POST")
            .header("authorization", format!("Bearer {}", secret.as_str()))
            .header("content-type", "application/json");
        let body = Bytes::from(json!({ "access_token": token }).to_string());
        let verified: Verified = self
            .client
            .json(
                &format!("{CLERK_API}/oauth_applications/access_tokens/verify"),
                request,
                body,
            )
            .await
            .map_err(upstream)?;
        if verified.revoked
            || verified.expired
            || !verified
                .client_id
                .is_some_and(|id| self.config.oauth_client_ids.contains(&id))
        {
            return Err(invalid());
        }
        Ok(verified.subject)
    }

    fn allowed(&self, subject: String) -> Result<String, ApiError> {
        if subject.is_empty() {
            return Err(invalid());
        }
        if self.is_allowed(&subject) {
            Ok(subject)
        } else {
            // What an operator needs to add the user.  The provider vouched
            // for the value, but it still reaches a terminal.
            eprintln!(
                "t3-connect-server: refused {}: not an identity.user",
                subject.escape_debug()
            );
            Err(ApiError::Auth(AuthReason::NotAuthorized))
        }
    }

    /// Whether the operator lets this user in.
    pub(crate) fn is_allowed(&self, subject: &str) -> bool {
        self.config.allow_any_user || self.config.users.iter().any(|user| user.subject == subject)
    }

    /// Digests of the addresses that are proven to be a user's.
    pub(crate) async fn addresses(&self, subject: &str) -> Result<Vec<String>, ApiError> {
        #[derive(Deserialize)]
        struct User {
            email_addresses: Vec<Address>,
        }
        #[derive(Deserialize)]
        struct Address {
            email_address: String,
            verification: Option<Verification>,
        }
        #[derive(Deserialize)]
        struct Verification {
            status: String,
        }
        let listed = self
            .config
            .users
            .iter()
            .find(|user| user.subject == subject)
            .filter(|user| !user.emails.is_empty());
        if let Some(user) = listed {
            return Ok(user
                .emails
                .iter()
                .map(|email| address_digest(email))
                .collect());
        }
        let Some(secret) = &self.clerk_secret else {
            return Ok(Vec::new());
        };
        // Subjects come from verified tokens, but still become one segment.
        let subject = subject
            .bytes()
            .map(|b| match b {
                b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_' | b'-' => char::from(b).to_string(),
                _ => format!("%{b:02X}"),
            })
            .collect::<String>();
        let request =
            Request::builder().header("authorization", format!("Bearer {}", secret.as_str()));
        let user: User = self
            .client
            .json(
                &format!("{CLERK_API}/v1/users/{subject}"),
                request,
                Bytes::new(),
            )
            .await
            .map_err(|_| ApiError::Upstream)?;
        Ok(user
            .email_addresses
            .iter()
            .filter(|address| {
                address
                    .verification
                    .as_ref()
                    .is_some_and(|verification| verification.status == "verified")
            })
            .map(|address| address_digest(&address.email_address))
            .collect())
    }

    /// The provider's keys, fetched again when they are old or lack this
    /// one.  Anyone can name a key, so fetches are rare whoever asks, and a
    /// provider that is down does not hold up keys that are known.
    async fn keys_with(&self, key_id: &str) -> Result<Arc<JwkSet>, ApiError> {
        let knows = |fetched: &Fetched| fetched.keys.find(key_id).is_some();
        let fresh = |fetched: &Fetched| knows(fetched) && fetched.at.elapsed() < KEYS_TTL;
        let stored = self.keys.borrow().clone();
        if let Some(stored) = stored.filter(fresh) {
            return Ok(stored.keys);
        }
        let _turn = self
            .fetching
            .acquire()
            .await
            .map_err(|_| ApiError::Upstream)?;
        // Whoever had the turn before may have brought what is needed.
        let stored = self.keys.borrow().clone();
        let tried = *self.tried.borrow();
        if stored.as_ref().is_some_and(fresh)
            || tried.is_some_and(|tried| tried.elapsed() < FETCH_INTERVAL)
        {
            return stored.map(|stored| stored.keys).ok_or(ApiError::Upstream);
        }
        self.tried.send_replace(Some(Instant::now()));
        let url = self.config.jwks_url.as_deref().unwrap_or_default();
        let fetched = self
            .client
            .json(url, Request::builder(), Bytes::new())
            .await;
        match fetched {
            Ok(keys) => {
                let keys = Arc::new(keys);
                self.keys.send_replace(Some(Fetched {
                    keys: Arc::clone(&keys),
                    at: Instant::now(),
                }));
                Ok(keys)
            }
            Err(error) => {
                eprintln!("t3-connect-server: identity provider keys: {error}");
                stored
                    .filter(knows)
                    .map(|stored| stored.keys)
                    .ok_or(ApiError::Upstream)
            }
        }
    }
}

fn invalid() -> ApiError {
    ApiError::Auth(AuthReason::InvalidBearer)
}

fn upstream(error: FetchError) -> ApiError {
    match error {
        FetchError::Status(status) if (400..500).contains(&status) && status != 429 => invalid(),
        _ => ApiError::Upstream,
    }
}

fn category(token: &str) -> Option<String> {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    let header = URL_SAFE_NO_PAD.decode(token.split('.').next()?).ok()?;
    serde_json::from_slice::<HeaderCategory>(&header).ok()?.cat
}
