//! The tokens of a Clerk application, for T3 Code's apps as they are.
//!
//! Clerk's session and OAuth tokens are RS256 JWTs of an ordinary issuer.
//! Its opaque OAuth tokens and its people's addresses need its API.

use std::path::Path;

use bytes::Bytes;
use chrono::Utc;
use http::Request;
use jsonwebtoken::Algorithm;
use serde::Deserialize;
use serde_json::json;
use tunnel_public::{
    adapter::{BoxFuture, ForeignPeople},
    digest::from_base64url,
    https::{FetchError, HttpsClient},
    identity::{AccessError, Person},
    jwks::{Expected, KeySet, TokenError},
    provider::read_secret,
};
use zeroize::Zeroizing;

use crate::settings::ClerkSettings;

const API: &str = "https://api.clerk.com";
/// Clerk's marks for a session token and a templated session token.
const SESSION_CATEGORIES: [&str; 2] = ["cl_B7d4PD111AAA", "cl_B7d4PD222AAA"];

/// What Clerk's opaque OAuth tokens begin with.
pub(crate) const OPAQUE_PREFIX: &str = "oat_";

pub(crate) struct Clerk {
    settings: ClerkSettings,
    secret: Option<Zeroizing<String>>,
    client: HttpsClient,
    keys: KeySet,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Kind {
    Session,
    OAuth,
}

#[derive(Debug, Deserialize)]
struct Claims {
    sub: String,
    /// The OAuth client, on access tokens.
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    azp: Option<String>,
}

fn invalid() -> AccessError {
    AccessError::Invalid
}

impl Clerk {
    pub(crate) fn new(settings: ClerkSettings, secrets: &Path) -> Result<Self, String> {
        let secret = read_secret(secrets, settings.secret_key_file.as_deref())?;
        let ca = settings.ca_file.as_ref().map(|file| secrets.join(file));
        let client = HttpsClient::from_file(ca.as_deref())?;
        Ok(Self {
            keys: KeySet::new(settings.jwks_uri(), client.clone()),
            settings,
            secret,
            client,
        })
    }

    /// Clerk's id of the user behind a token of either kind.
    async fn any_token(&self, token: &str) -> Result<String, AccessError> {
        if token.starts_with(OPAQUE_PREFIX) {
            return self.opaque_token(token).await;
        }
        let header = jsonwebtoken::decode_header(token).map_err(|_| invalid())?;
        let kind = match header.typ.as_deref() {
            Some("at+jwt" | "application/at+jwt") => Kind::OAuth,
            Some("JWT") | None => Kind::Session,
            Some(_) => return Err(invalid()),
        };
        self.jwt(token, &header, kind).await
    }

    /// Clerk's id of the user behind a session token.
    async fn session_token(&self, token: &str) -> Result<String, AccessError> {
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
    ) -> Result<String, AccessError> {
        if header.kid.is_none() {
            return Err(invalid());
        }
        let claims: Claims = self
            .keys
            .verify(
                token,
                header,
                &Expected {
                    issuer: &self.settings.issuer,
                    audience: (kind == Kind::Session).then_some(self.settings.audience.as_str()),
                    algorithms: &[Algorithm::RS256],
                },
            )
            .await
            .map_err(|error| match error {
                TokenError::Invalid(_) => invalid(),
                TokenError::Unavailable => AccessError::Upstream,
            })?;
        let meant = match kind {
            // Clerk signs every kind of token with the same keys, and this
            // header says what a token is for.
            Kind::Session => category(token)
                .is_none_or(|category| SESSION_CATEGORIES.contains(&category.as_str())),
            Kind::OAuth => {
                !claims.sub.starts_with("mch_") && self.is_client(claims.client_id.or(claims.azp))
            }
        };
        if meant {
            Ok(claims.sub)
        } else {
            Err(invalid())
        }
    }

    fn is_client(&self, id: Option<String>) -> bool {
        id.is_some_and(|id| self.settings.oauth_client_ids.contains(&id))
    }

    /// Clerk's opaque OAuth tokens can only be checked with its API.
    async fn opaque_token(&self, token: &str) -> Result<String, AccessError> {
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
        let secret = self.secret.as_ref().ok_or_else(invalid)?;
        let request = Request::post("/")
            .header("authorization", format!("Bearer {}", secret.as_str()))
            .header("content-type", "application/json");
        let body = Bytes::from(json!({ "access_token": token }).to_string());
        let verified: Verified = self
            .client
            .json(
                &format!("{API}/oauth_applications/access_tokens/verify"),
                request,
                body,
            )
            .await
            .map_err(|error| match error {
                FetchError::Status(status, _) if (400..500).contains(&status) && status != 429 => {
                    invalid()
                }
                _ => AccessError::Upstream,
            })?;
        if verified.revoked || verified.expired || !self.is_client(verified.client_id) {
            return Err(invalid());
        }
        Ok(verified.subject)
    }

    /// What Clerk's API knows of a user.
    async fn user(&self, subject: &str) -> Result<Person, AccessError> {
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
        let secret = self.secret.as_ref().ok_or(AccessError::Upstream)?;
        // Subjects come from verified tokens, but still become one segment.
        let segment: String = subject
            .bytes()
            .map(|b| match b {
                b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_' | b'-' => char::from(b).to_string(),
                _ => format!("%{b:02X}"),
            })
            .collect();
        let request =
            Request::builder().header("authorization", format!("Bearer {}", secret.as_str()));
        let user: User = self
            .client
            .json(&format!("{API}/v1/users/{segment}"), request, Bytes::new())
            .await
            .map_err(|_| AccessError::Upstream)?;
        let verified: Vec<String> = user
            .email_addresses
            .into_iter()
            .filter(|address| {
                address
                    .verification
                    .as_ref()
                    .is_some_and(|verification| verification.status == "verified")
            })
            .map(|address| address.email_address.trim().to_ascii_lowercase())
            .collect();
        Ok(Person {
            issuer: self.settings.issuer.clone(),
            subject: subject.to_owned(),
            email: verified.first().cloned(),
            verified,
            unverified: None,
            name: None,
            picture: None,
            seen_at: Utc::now().timestamp(),
            signed_out_at: 0,
        })
    }
}

impl ForeignPeople for Clerk {
    fn issuer(&self) -> &str {
        &self.settings.issuer
    }

    fn admits(&self, subject: &str) -> bool {
        self.settings.any_user || self.settings.users.iter().any(|user| user == subject)
    }

    fn subject<'a>(
        &'a self,
        token: &'a str,
        app: bool,
    ) -> BoxFuture<'a, Result<String, AccessError>> {
        Box::pin(async move {
            if app {
                self.session_token(token).await
            } else {
                self.any_token(token).await
            }
        })
    }

    fn knows_people(&self) -> bool {
        self.secret.is_some()
    }

    fn person<'a>(&'a self, subject: &'a str) -> BoxFuture<'a, Result<Person, AccessError>> {
        Box::pin(self.user(subject))
    }
}

fn category(token: &str) -> Option<String> {
    #[derive(Deserialize)]
    struct Header {
        #[serde(default)]
        cat: Option<String>,
    }
    let header = from_base64url(token.split('.').next()?)?;
    serde_json::from_slice::<Header>(&header).ok()?.cat
}
