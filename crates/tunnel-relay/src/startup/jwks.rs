//! Relay signing-key policy. Only deployment configuration can select an
//! endpoint. Token headers and request traffic never trigger networking.

use std::{collections::BTreeMap, fs, sync::Arc, time::Duration};

use futures_util::future::try_join_all;
use http::Uri;
use jsonwebtoken::{Algorithm, DecodingKey};
use serde::Deserialize;
use tunnel_catalog::{ApprovedJwk, OidcConfig, OidcKeyPublisher, OidcVerifier};

use super::{StartupError, jwks_http};
use crate::{OidcJwksSource, ServeConfig};

const MAX_SOURCES: usize = 8;
const REFRESH: Duration = Duration::from_secs(300);
const MAX_STALE: Duration = Duration::from_secs(900);
const INVALID_SOURCE: &str = "configure a JWKS file or 1..=8 distinct HTTPS JWKS URLs";

impl OidcJwksSource {
    /// Validate shape and scheme offline. A malformed URL must never fall
    /// back to opening a file. Keep native Windows drive paths working.
    pub(crate) fn resolve(&self) -> Result<Option<Vec<Uri>>, &'static str> {
        match self {
            Self::One(path) => {
                let text = path.to_str().ok_or(INVALID_SOURCE)?;
                if text.trim().is_empty() || text.contains(char::is_control) {
                    return Err(INVALID_SOURCE);
                }
                if text
                    .trim_start()
                    .split_once(':')
                    .is_some_and(|(scheme, _)| scheme.len() > 1 && !scheme.contains(['/', '\\']))
                {
                    return Ok(Some(vec![jwks_http::validate_url(text)?]));
                }
                Ok(None)
            }
            Self::Urls(endpoints) => {
                if !(1..=MAX_SOURCES).contains(&endpoints.len()) {
                    return Err(INVALID_SOURCE);
                }
                let mut urls = Vec::with_capacity(endpoints.len());
                for source in endpoints {
                    let uri = jwks_http::validate_url(source)?;
                    if urls.contains(&uri) {
                        return Err(INVALID_SOURCE);
                    }
                    urls.push(uri);
                }
                Ok(Some(urls))
            }
        }
    }
}

/// Build the issuer-bound OIDC verifier. Remote URLs form one trust set.
/// Refuse startup if any source fails. On refresh, keep the last complete
/// snapshot for up to 15 minutes from its successful installation.
///
/// # Errors
/// A source is unavailable or its keys or issuer policy are invalid.
pub async fn oidc_verifier(config: &ServeConfig) -> Result<Arc<OidcVerifier>, StartupError> {
    let source = &config.oidc_jwks_path;
    let settings = |keys| {
        OidcConfig::new(
            config.oidc_issuer.clone(),
            config.oidc_audience.clone(),
            keys,
        )
    };
    if let Some(urls) = source.resolve()? {
        let keys = download_all(&urls).await?;
        let (verifier, publisher) = OidcVerifier::new_refreshable(settings(keys)?, MAX_STALE)?;
        tokio::spawn(refresh(publisher, move || {
            let urls = urls.clone();
            async move { download_all(&urls).await }
        }));
        Ok(Arc::new(verifier))
    } else if let OidcJwksSource::One(path) = source {
        let keys = parse_jwks(&fs::read(path)?)?;
        Ok(Arc::new(OidcVerifier::new(settings(keys)?)?))
    } else {
        Err(INVALID_SOURCE.into())
    }
}

async fn download_all(urls: &[Uri]) -> Result<Vec<ApprovedJwk>, StartupError> {
    let documents = try_join_all(urls.iter().map(jwks_http::download)).await?;
    parse_documents(&documents, true)
}

async fn refresh<F, Fut>(publisher: OidcKeyPublisher, load: F)
where
    F: Fn() -> Fut,
    Fut: Future<Output = Result<Vec<ApprovedJwk>, StartupError>>,
{
    loop {
        tokio::select! {
            biased;
            () = publisher.closed() => break,
            result = async {
                tokio::time::sleep(REFRESH).await;
                load().await
            } => {
                if result.and_then(|keys| Ok(publisher.replace(keys)?)).is_err() {
                    tracing::warn!("OIDC JWKS refresh failed; previous key expiry unchanged");
                }
            }
        }
    }
}

#[derive(Deserialize)]
struct Jwks {
    keys: Vec<Jwk>,
}

#[derive(Deserialize)]
struct Jwk {
    kid: Option<String>,
    kty: String,
    alg: Option<String>,
    #[serde(rename = "use")]
    usage: Option<String>,
    key_ops: Option<Vec<String>>,
    n: Option<String>,
    e: Option<String>,
    #[serde(flatten)]
    extra: BTreeMap<String, serde::de::IgnoredAny>,
}

/// Parse a local JWKS file into the approved RS256 keys.
///
/// # Errors
/// A document is malformed, empty or contains an unapproved key.
pub fn parse_jwks(bytes: &[u8]) -> Result<Vec<ApprovedJwk>, StartupError> {
    parse_documents(&[bytes], false)
}

fn parse_documents(
    documents: &[impl AsRef<[u8]>],
    remote: bool,
) -> Result<Vec<ApprovedJwk>, StartupError> {
    let mut approved = Vec::new();
    let mut seen = BTreeMap::new();
    for document in documents {
        let jwks: Jwks = serde_json::from_slice(document.as_ref())
            .map_err(|_| "malformed OIDC JWKS document")?;
        let mut signing_key = false;
        for key in jwks.keys {
            if ["d", "p", "q", "dp", "dq", "qi", "oth", "k"]
                .iter()
                .any(|field| key.extra.contains_key(*field))
            {
                return Err("OIDC JWKS must contain only public keys".into());
            }
            if key.kty != "RSA"
                || key.alg.as_deref().unwrap_or("RS256") != "RS256"
                || key.usage.as_deref().unwrap_or("sig") != "sig"
                || key.key_ops.as_ref().is_some_and(|ops| ops != &["verify"])
            {
                // Hosted providers often publish multiple algorithms and
                // encryption keys alongside their RS256 signing keys.
                if remote {
                    continue;
                }
                return Err("OIDC JWKS contains a key not approved for RS256 verification".into());
            }
            let kid = key.kid.ok_or("OIDC key has no key ID")?;
            let n = key.n.ok_or("OIDC RSA key has no modulus")?;
            let e = key.e.ok_or("OIDC RSA key has no exponent")?;
            signing_key = true;
            if let Some((modulus, exponent)) = seen.get(&kid) {
                if remote && modulus == &n && exponent == &e {
                    continue;
                }
                return Err("duplicate or ambiguous OIDC JWKS key ID".into());
            }
            if seen.len() >= 32 {
                return Err("OIDC JWKS exceeds 32 signing keys".into());
            }
            let decoding = DecodingKey::from_rsa_components(&n, &e)
                .map_err(|_| "invalid OIDC JWKS public key")?;
            seen.insert(kid.clone(), (n, e));
            approved.push(ApprovedJwk::from_decoding_key(
                kid,
                Algorithm::RS256,
                decoding,
            )?);
        }
        if !signing_key {
            return Err("OIDC JWKS contains no approved keys".into());
        }
    }
    if approved.is_empty() {
        return Err("no OIDC JWKS sources".into());
    }
    Ok(approved)
}

#[cfg(test)]
mod tests;
