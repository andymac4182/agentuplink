//! Signing in with a tenant's own identity provider, as its client.
//!
//! Any OpenID provider works from its discovery document, and any OAuth 2.0
//! provider from its endpoints.  The relay asks who someone is and keeps
//! nothing of the provider's: no access token, no refresh token.

use std::{path::Path, sync::Arc};

use base64::{Engine, engine::general_purpose::STANDARD};
use bytes::Bytes;
use chrono::Utc;
use http::{Request, header};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::Value;
use t3_connect_core::{base64url, host_request::is_address, sha256};
use url::Url;
use zeroize::Zeroizing;

use crate::{
    cached::Cached,
    https::{FetchError, HttpsClient},
    identity::Person,
    jwks::{Expected, KeySet, PUBLIC_KEY_ALGORITHMS, TokenError},
    tenant::{ClientAuth, ProviderSettings},
};

/// Longer ones are no names or addresses.
const MAX_CLAIM: usize = 256;

pub(crate) struct Provider {
    settings: ProviderSettings,
    secret: Option<Zeroizing<String>>,
    client: HttpsClient,
    metadata: Cached<Metadata>,
}

/// What the discovery document or the settings say.
struct Metadata {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    userinfo_endpoint: Option<String>,
    /// Present when ID tokens are used.
    keys: Option<KeySet>,
    client_auth: ClientAuth,
    /// The provider says that it always names itself in its answer.
    names_itself: bool,
}

#[derive(Deserialize)]
struct Discovery {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    #[serde(default)]
    userinfo_endpoint: Option<String>,
    jwks_uri: String,
    #[serde(default)]
    token_endpoint_auth_methods_supported: Option<Vec<String>>,
    #[serde(default)]
    authorization_response_iss_parameter_supported: bool,
}

/// The relay's half of one sign-in at the provider.
pub(crate) struct Attempt<'a> {
    pub(crate) redirect_uri: &'a str,
    pub(crate) state: &'a str,
    pub(crate) nonce: &'a str,
    pub(crate) verifier: &'a str,
}

/// Why nobody was signed in, for the log.
#[derive(Debug)]
pub(crate) enum ProviderError {
    Unavailable(String),
    /// The provider's answer cannot be believed or used.
    Refused(String),
}

impl std::fmt::Display for ProviderError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (Self::Unavailable(reason) | Self::Refused(reason)) = self;
        formatter.write_str(reason)
    }
}

fn refused(reason: impl Into<String>) -> ProviderError {
    ProviderError::Refused(reason.into())
}

/// Exact, but for the slash that some issuers end with and some people
/// leave out.
fn same_issuer(one: &str, other: &str) -> bool {
    one.trim_end_matches('/') == other.trim_end_matches('/')
}

impl Provider {
    pub(crate) fn new(settings: ProviderSettings, secrets: &Path) -> Result<Self, String> {
        let secret = read_secret(secrets, settings.client_secret_file.as_deref())?;
        let ca = settings.ca_file.as_ref().map(|file| secrets.join(file));
        Ok(Self {
            secret,
            client: HttpsClient::from_file(ca.as_deref())?,
            settings,
            metadata: Cached::new("identity provider discovery"),
        })
    }

    /// What the sign-in page calls the provider.
    pub(crate) fn name(&self) -> String {
        self.settings.name.clone().unwrap_or_else(|| {
            Url::parse(&self.settings.issuer)
                .ok()
                .and_then(|url| url.host_str().map(str::to_owned))
                .unwrap_or_else(|| self.settings.issuer.clone())
        })
    }

    async fn metadata(&self) -> Result<Arc<Metadata>, ProviderError> {
        self.metadata
            .get(|_| true, self.discover())
            .await
            .ok_or_else(|| ProviderError::Unavailable("discovery is not available".into()))
    }

    /// Whether the provider can be used now.
    pub(crate) async fn check(&self) -> Result<(), String> {
        self.discover()
            .await
            .map(drop)
            .map_err(|error| error.to_string())
    }

    async fn discover(&self) -> Result<Metadata, FetchError> {
        let settings = &self.settings;
        let key_set = |url: String| KeySet::new(url, self.client.clone());
        if let (Some(authorize), Some(token)) =
            (&settings.authorization_endpoint, &settings.token_endpoint)
        {
            return Ok(Metadata {
                issuer: settings.issuer.clone(),
                authorization_endpoint: authorize.clone(),
                token_endpoint: token.clone(),
                userinfo_endpoint: settings.userinfo_endpoint.clone(),
                keys: settings.jwks_uri.clone().map(key_set),
                client_auth: settings.client_auth.unwrap_or(ClientAuth::Basic),
                names_itself: false,
            });
        }
        let url = format!(
            "{}/.well-known/openid-configuration",
            settings.issuer.trim_end_matches('/')
        );
        let found: Discovery = self
            .client
            .json(&url, Request::builder(), Bytes::new())
            .await?;
        // A document about someone else would send people, and the client
        // secret, there.
        if !same_issuer(&found.issuer, &settings.issuer) {
            return Err(FetchError::Unreachable(format!(
                "the discovery document is about {}",
                found.issuer.escape_debug()
            )));
        }
        let endpoints = [
            Some(&found.authorization_endpoint),
            Some(&found.token_endpoint),
            Some(&found.jwks_uri),
            found.userinfo_endpoint.as_ref(),
        ];
        if endpoints
            .into_iter()
            .flatten()
            .any(|url| !url.starts_with("https://"))
        {
            return Err(FetchError::Unreachable(
                "the discovery document names an endpoint without https".into(),
            ));
        }
        let supported = found.token_endpoint_auth_methods_supported;
        let takes = |method: &str| {
            supported
                .as_ref()
                .is_some_and(|methods| methods.iter().any(|known| known == method))
        };
        // OpenID's default is Basic when the document says nothing.
        let found_auth = if takes("client_secret_post") && !takes("client_secret_basic") {
            ClientAuth::Post
        } else {
            ClientAuth::Basic
        };
        Ok(Metadata {
            issuer: found.issuer,
            authorization_endpoint: found.authorization_endpoint,
            token_endpoint: found.token_endpoint,
            userinfo_endpoint: found.userinfo_endpoint,
            keys: Some(key_set(found.jwks_uri)),
            client_auth: settings.client_auth.unwrap_or(found_auth),
            names_itself: found.authorization_response_iss_parameter_supported,
        })
    }

    /// Where to send a person's browser.
    pub(crate) async fn authorization_url(
        &self,
        attempt: &Attempt<'_>,
        prompt: Option<&str>,
    ) -> Result<String, ProviderError> {
        let metadata = self.metadata().await?;
        let mut url = Url::parse(&metadata.authorization_endpoint)
            .map_err(|_| refused("the authorization endpoint is not a URL"))?;
        let mut query = url.query_pairs_mut();
        query
            .extend_pairs(&self.settings.authorization_parameters)
            .append_pair("response_type", "code")
            .append_pair("client_id", &self.settings.client_id)
            .append_pair("redirect_uri", attempt.redirect_uri)
            .append_pair("scope", &self.settings.scopes.join(" "))
            .append_pair("state", attempt.state)
            .append_pair(
                "code_challenge",
                &base64url(&sha256(attempt.verifier.as_bytes())),
            )
            .append_pair("code_challenge_method", "S256");
        if metadata.keys.is_some() {
            query.append_pair("nonce", attempt.nonce);
        }
        if let Some(prompt) = prompt {
            query.append_pair("prompt", prompt);
        }
        drop(query);
        Ok(url.into())
    }

    /// Whether an answer can have come from this provider.
    pub(crate) async fn answered(&self, issuer: Option<&str>) -> Result<bool, ProviderError> {
        let metadata = self.metadata().await?;
        Ok(match issuer {
            Some(issuer) => same_issuer(issuer, &metadata.issuer),
            None => !metadata.names_itself,
        })
    }

    /// Trade the provider's code for who signed in.
    pub(crate) async fn person(
        &self,
        code: &str,
        attempt: &Attempt<'_>,
    ) -> Result<Person, ProviderError> {
        #[derive(Deserialize)]
        struct Tokens {
            #[serde(default)]
            access_token: Option<String>,
            #[serde(default)]
            id_token: Option<String>,
        }
        let metadata = self.metadata().await?;
        let mut form = vec![
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", attempt.redirect_uri),
            ("code_verifier", attempt.verifier),
        ];
        let mut request =
            Request::post("/").header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
        match (&self.secret, metadata.client_auth) {
            (Some(secret), ClientAuth::Basic) => {
                // Both halves are form-encoded first (RFC 6749, 2.3.1).
                let encode = |value: &str| -> String {
                    url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
                };
                let pair = Zeroizing::new(format!(
                    "{}:{}",
                    encode(&self.settings.client_id),
                    encode(secret)
                ));
                let value = format!("Basic {}", STANDARD.encode(pair.as_bytes()));
                request = request.header(header::AUTHORIZATION, value);
            }
            (Some(secret), ClientAuth::Post) => {
                form.push(("client_id", &self.settings.client_id));
                form.push(("client_secret", secret));
            }
            (None, _) => form.push(("client_id", &self.settings.client_id)),
        }
        let body =
            serde_urlencoded::to_string(&form).map_err(|_| refused("the code cannot be sent"))?;
        let tokens: Tokens = self
            .client
            .json(&metadata.token_endpoint, request, body.into())
            .await
            .map_err(|error| fetch_failed("token endpoint", &error))?;

        let mut claims = Claims::default();
        if let Some(keys) = &metadata.keys {
            let token = tokens
                .id_token
                .as_deref()
                .ok_or_else(|| refused("the provider sent no ID token"))?;
            claims = self
                .id_token(token, keys, &metadata.issuer, attempt.nonce)
                .await?;
        }
        if let (Some(url), Some(token)) = (&metadata.userinfo_endpoint, &tokens.access_token)
            && (metadata.keys.is_none() || claims.email.is_none())
        {
            let info: serde_json::Map<String, Value> =
                self.with_token(url, token, "user information").await?;
            self.add_information(&mut claims, info, metadata.keys.is_some())?;
        }
        if claims.subject.is_empty() {
            return Err(refused("the provider did not say who signed in"));
        }
        let mut verified = Vec::new();
        let mut unverified = None;
        if let Some(email) = &claims.email {
            if claims.email_verified {
                verified.push(email.clone());
            } else {
                unverified = Some(email.trim().to_ascii_lowercase());
            }
        }
        if let (Some(url), Some(token)) = (&self.settings.emails_endpoint, &tokens.access_token) {
            #[derive(Deserialize)]
            struct Listed {
                email: String,
                #[serde(default)]
                verified: bool,
                #[serde(default)]
                primary: bool,
            }
            let mut listed: Vec<Listed> = self.with_token(url, token, "addresses").await?;
            listed.retain(|listed| listed.verified && is_address(&listed.email));
            if let Some(primary) = listed.iter().find(|listed| listed.primary) {
                claims.email = Some(primary.email.clone());
            }
            verified.extend(listed.into_iter().map(|listed| listed.email));
        }
        for email in &mut verified {
            *email = email.trim().to_ascii_lowercase();
        }
        verified.sort();
        verified.dedup();
        Ok(Person {
            issuer: metadata.issuer.trim_end_matches('/').to_owned(),
            subject: claims.subject,
            verified,
            unverified,
            email: claims.email,
            name: claims.name,
            picture: claims.picture,
            seen_at: Utc::now().timestamp(),
            signed_out_at: 0,
        })
    }

    async fn id_token(
        &self,
        token: &str,
        keys: &KeySet,
        issuer: &str,
        nonce: &str,
    ) -> Result<Claims, ProviderError> {
        #[derive(Deserialize)]
        struct IdToken {
            sub: String,
            aud: Value,
            #[serde(default)]
            azp: Option<String>,
            #[serde(default)]
            nonce: Option<String>,
            #[serde(flatten)]
            rest: serde_json::Map<String, Value>,
        }
        let header = jsonwebtoken::decode_header(token)
            .map_err(|_| refused("the ID token cannot be read"))?;
        let client_id = self.settings.client_id.as_str();
        let token: IdToken = keys
            .verify(
                token,
                &header,
                &Expected {
                    issuer,
                    audience: Some(client_id),
                    algorithms: PUBLIC_KEY_ALGORITHMS,
                },
            )
            .await
            .map_err(|error| match error {
                TokenError::Invalid(what) => refused(format!("the ID token's {what} is wrong")),
                TokenError::Unavailable => {
                    ProviderError::Unavailable("the provider's keys are not available".into())
                }
            })?;
        // Without this an ID token from another sign-in would do.
        if token.nonce.as_deref() != Some(nonce) {
            return Err(refused("the ID token is for another sign-in"));
        }
        let shared = matches!(&token.aud, Value::Array(all) if all.len() > 1);
        if token
            .azp
            .as_deref()
            .map_or(shared, |party| party != client_id)
        {
            return Err(refused("the ID token is for another client"));
        }
        let mut claims = Claims {
            subject: token.sub,
            ..Claims::default()
        };
        claims.describe(&token.rest);
        Ok(claims)
    }

    fn add_information(
        &self,
        claims: &mut Claims,
        info: serde_json::Map<String, Value>,
        signed_in: bool,
    ) -> Result<(), ProviderError> {
        let subject = match info.get(if signed_in {
            "sub"
        } else {
            self.settings.subject_claim.as_str()
        }) {
            Some(Value::String(subject)) => subject.clone(),
            Some(Value::Number(subject)) => subject.to_string(),
            _ => String::new(),
        };
        if !signed_in {
            claims.subject = subject;
        } else if subject != claims.subject {
            return Err(refused("the user information is about someone else"));
        }
        claims.describe(&info);
        Ok(())
    }

    async fn with_token<T: DeserializeOwned>(
        &self,
        url: &str,
        token: &str,
        what: &str,
    ) -> Result<T, ProviderError> {
        let request = Request::builder().header(header::AUTHORIZATION, format!("Bearer {token}"));
        self.client
            .json(url, request, Bytes::new())
            .await
            .map_err(|error| fetch_failed(what, &error))
    }
}

fn fetch_failed(what: &str, error: &FetchError) -> ProviderError {
    let reason = format!("{what} {error}");
    match error {
        FetchError::Status(400..500, _) | FetchError::Body => ProviderError::Refused(reason),
        _ => ProviderError::Unavailable(reason),
    }
}

/// What a provider says about a person, wherever it says it.
#[derive(Debug, Default)]
struct Claims {
    subject: String,
    email: Option<String>,
    email_verified: bool,
    name: Option<String>,
    picture: Option<String>,
}

impl Claims {
    /// Take over what `members` say and nothing said so far.
    fn describe(&mut self, members: &serde_json::Map<String, Value>) {
        let text = |name: &str| {
            let text = members.get(name)?.as_str()?.trim();
            (!text.is_empty() && text.len() <= MAX_CLAIM && !text.contains(char::is_control))
                .then(|| text.to_owned())
        };
        if self.email.is_none()
            && let Some(email) = text("email").filter(|email| is_address(email))
        {
            self.email = Some(email);
            // Some providers send the text.
            self.email_verified = match members.get("email_verified") {
                Some(Value::Bool(verified)) => *verified,
                Some(Value::String(verified)) => verified == "true",
                _ => false,
            };
        }
        self.name = self.name.take().or_else(|| text("name"));
        self.picture = self
            .picture
            .take()
            .or_else(|| text("picture").filter(|url| url.starts_with("https://")));
    }
}

/// A secret of one line in the secrets directory.
pub(crate) fn read_secret(
    secrets: &Path,
    file: Option<&str>,
) -> Result<Option<Zeroizing<String>>, String> {
    let Some(file) = file else { return Ok(None) };
    let path = secrets.join(file);
    let text = std::fs::read_to_string(&path)
        .map(Zeroizing::new)
        .map_err(|error| format!("{}: {error}", path.display()))?;
    let secret = text.trim();
    if secret.is_empty() || secret.contains(char::is_whitespace) {
        return Err(format!("{}: not one line of a secret", path.display()));
    }
    Ok(Some(Zeroizing::new(secret.to_owned())))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn a_claim_is_taken_once_and_an_address_with_its_own_proof() {
        let mut claims = Claims::default();
        claims.describe(
            json!({"email": "a@b.test", "name": "Ann\u{7}"})
                .as_object()
                .unwrap(),
        );
        assert_eq!(claims.email.as_deref(), Some("a@b.test"));
        assert!(!claims.email_verified);
        assert_eq!(claims.name, None);
        // The proof beside another address is not for this one.
        claims.describe(
            json!({"email": "c@d.test", "email_verified": true, "name": "Ann",
                "picture": "javascript:1"})
            .as_object()
            .unwrap(),
        );
        assert_eq!(claims.email.as_deref(), Some("a@b.test"));
        assert!(!claims.email_verified);
        assert_eq!(claims.name.as_deref(), Some("Ann"));
        assert_eq!(claims.picture, None);
    }

    #[test]
    fn an_issuer_may_end_with_a_slash_and_differ_in_nothing_else() {
        assert!(same_issuer("https://a.test/", "https://a.test"));
        for other in ["https://a.test/b", "http://a.test", "https://A.test"] {
            assert!(!same_issuer("https://a.test", other));
        }
    }
}
