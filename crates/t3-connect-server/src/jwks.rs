//! Tokens that an identity provider signed.

use bytes::Bytes;
use chrono::Utc;
use http::Request;
use jsonwebtoken::{
    Algorithm, DecodingKey, Header, Validation,
    jwk::{Jwk, JwkSet, PublicKeyUse},
};
use serde::{Deserialize, de::DeserializeOwned};

use crate::{cached::Cached, https::HttpsClient};

const LEEWAY_SECONDS: u64 = 5;

/// Every algorithm with a public key.  An HMAC would make the published key
/// the secret.
pub(crate) const PUBLIC_KEY_ALGORITHMS: &[Algorithm] = &[
    Algorithm::RS256,
    Algorithm::RS384,
    Algorithm::RS512,
    Algorithm::PS256,
    Algorithm::PS384,
    Algorithm::PS512,
    Algorithm::ES256,
    Algorithm::ES384,
    Algorithm::EdDSA,
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum TokenError {
    Invalid(&'static str),
    /// The provider's keys cannot be had now.
    Unavailable,
}

pub(crate) struct Expected<'a> {
    pub(crate) issuer: &'a str,
    /// `None` leaves the audience to the caller.
    pub(crate) audience: Option<&'a str>,
    pub(crate) algorithms: &'a [Algorithm],
}

pub(crate) struct KeySet {
    url: String,
    client: HttpsClient,
    keys: Cached<JwkSet>,
}

#[derive(Deserialize)]
struct Critical {
    #[serde(default)]
    crit: Option<serde_json::Value>,
}

#[derive(Deserialize)]
struct IssuedAt {
    #[serde(default)]
    iat: Option<f64>,
}

impl KeySet {
    pub(crate) fn new(url: String, client: HttpsClient) -> Self {
        Self {
            url,
            client,
            keys: Cached::new("identity provider keys"),
        }
    }

    /// A token's claims, once its signature, issuer, audience and times are
    /// what they should be.
    pub(crate) async fn verify<T: DeserializeOwned>(
        &self,
        token: &str,
        header: &Header,
        expected: &Expected<'_>,
    ) -> Result<T, TokenError> {
        if !expected.algorithms.contains(&header.alg) {
            return Err(TokenError::Invalid("algorithm"));
        }
        let encoded = token.split('.').next().unwrap_or_default();
        let critical = t3_connect_core::from_base64url(encoded)
            .and_then(|header| serde_json::from_slice::<Critical>(&header).ok());
        if critical.is_none_or(|header| header.crit.is_some()) {
            return Err(TokenError::Invalid("header"));
        }
        let keys = self
            .keys
            .get(
                |keys| find(keys, header).is_some(),
                self.client
                    .json(&self.url, Request::builder(), Bytes::new()),
            )
            .await
            .ok_or(TokenError::Unavailable)?;
        let key = find(&keys, header).ok_or(TokenError::Invalid("key"))?;
        if key
            .common
            .key_algorithm
            .is_some_and(|only| format!("{only:?}") != format!("{:?}", header.alg))
        {
            return Err(TokenError::Invalid("algorithm"));
        }
        let key = DecodingKey::from_jwk(key).map_err(|_| TokenError::Invalid("key"))?;
        let mut validation = Validation::new(header.alg);
        validation.leeway = LEEWAY_SECONDS;
        validation.validate_nbf = true;
        validation.set_issuer(&[expected.issuer]);
        match expected.audience {
            Some(audience) => {
                validation.set_audience(&[audience]);
                validation.set_required_spec_claims(&["exp", "iss", "sub", "aud"]);
            }
            None => {
                validation.validate_aud = false;
                validation.set_required_spec_claims(&["exp", "iss", "sub"]);
            }
        }
        let issued = jsonwebtoken::decode::<IssuedAt>(token, &key, &validation)
            .map_err(|_| TokenError::Invalid("claims or signature"))?;
        #[allow(clippy::cast_precision_loss)]
        let latest = (Utc::now().timestamp() + LEEWAY_SECONDS.cast_signed()) as f64;
        if issued.claims.iat.is_some_and(|iat| iat > latest) {
            return Err(TokenError::Invalid("issued in the future"));
        }
        jsonwebtoken::decode::<T>(token, &key, &validation)
            .map(|token| token.claims)
            .map_err(|_| TokenError::Invalid("claims"))
    }
}

/// The key a header names.  A provider with a single key need not name it.
fn find<'a>(keys: &'a JwkSet, header: &Header) -> Option<&'a Jwk> {
    let key = match &header.kid {
        Some(id) => keys.find(id)?,
        None => match keys.keys.as_slice() {
            [only] => only,
            _ => return None,
        },
    };
    let signs = !matches!(key.common.public_key_use, Some(PublicKeyUse::Encryption));
    signs.then_some(key)
}
