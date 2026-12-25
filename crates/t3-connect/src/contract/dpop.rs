//! DPoP proofs, as `dpop.ts` verifies them.
//!
//! The order of the checks is part of the contract: a client that sent a
//! proof for the wrong key learns that before it learns about its clock.
//! Replay is the caller's check, because it needs a store.

use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::contract::{base64url, from_base64url, sha256};

/// How far `iat` may sit from this server's clock, either way.
pub const MAX_CLOCK_SKEW_SECONDS: i64 = 300;

/// The reason a client sees, `dpopFailureReason`.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureReason {
    TimeWindow,
    KeyMismatch,
    RequestMismatch,
    TokenMismatch,
    Replay,
    InvalidProof,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedProof {
    pub thumbprint: String,
    pub jti: String,
    pub iat: i64,
}

impl VerifiedProof {
    /// When the proof can no longer pass its time check, so its replay
    /// record may go.
    pub fn replay_expires_at(&self) -> i64 {
        self.iat + MAX_CLOCK_SKEW_SECONDS + 1
    }
}

pub struct ProofRequest<'a> {
    pub proof: Option<&'a str>,
    pub method: &'a str,
    pub url: &'a str,
    pub now_seconds: i64,
    /// The key the access token is bound to.
    pub thumbprint: Option<&'a str>,
    /// The access token the proof must cover.
    pub access_token: Option<&'a str>,
}

#[derive(Deserialize)]
struct ProofHeader {
    typ: String,
    alg: String,
    jwk: Jwk,
}

#[derive(Deserialize)]
struct Jwk {
    kty: String,
    crv: String,
    x: String,
    y: String,
    /// A private key in a public header: refused.
    #[serde(default)]
    d: Option<serde_json::Value>,
}

#[derive(Deserialize)]
struct ProofClaims {
    htm: String,
    htu: String,
    jti: String,
    iat: i64,
    #[serde(default)]
    ath: Option<String>,
}

pub fn verify(request: &ProofRequest<'_>) -> Result<VerifiedProof, FailureReason> {
    let invalid = FailureReason::InvalidProof;
    let proof = request
        .proof
        .filter(|proof| !proof.trim().is_empty())
        .ok_or(invalid)?;
    let parts: Vec<&str> = proof.split('.').collect();
    let [header, claims, signature] = parts[..] else {
        return Err(invalid);
    };
    let signed = &proof[..header.len() + 1 + claims.len()];
    let header: ProofHeader = decode(header).ok_or(invalid)?;
    let claims: ProofClaims = decode(claims).ok_or(invalid)?;
    if header.typ != "dpop+jwt"
        || header.alg != "ES256"
        || header.jwk.kty != "EC"
        || header.jwk.crv != "P-256"
        || header.jwk.d.is_some()
        || claims.htm.is_empty()
        || claims.jti.is_empty()
    {
        return Err(invalid);
    }

    let thumbprint = thumbprint(&header.jwk);
    if request
        .thumbprint
        .is_some_and(|expected| expected != thumbprint)
    {
        return Err(FailureReason::KeyMismatch);
    }
    if !claims.htm.eq_ignore_ascii_case(request.method) {
        return Err(FailureReason::RequestMismatch);
    }
    if normalize_htu(request.url).as_deref() != Some(claims.htu.as_str()) {
        return Err(FailureReason::RequestMismatch);
    }
    if let Some(token) = request.access_token {
        let expected = base64url(&sha256(token.as_bytes()));
        if claims.ath.as_deref() != Some(expected.as_str()) {
            return Err(FailureReason::TokenMismatch);
        }
    }

    let coordinate = |value: &str| from_base64url(value).filter(|bytes| bytes.len() == 32);
    let x = coordinate(&header.jwk.x).ok_or(invalid)?;
    let y = coordinate(&header.jwk.y).ok_or(invalid)?;
    let key = [&[4_u8][..], &x, &y].concat();
    let signature = from_base64url(signature).ok_or(invalid)?;
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, key)
        .verify(signed.as_bytes(), &signature)
        .map_err(|_| invalid)?;

    if request.now_seconds.abs_diff(claims.iat) > MAX_CLOCK_SKEW_SECONDS.unsigned_abs() {
        return Err(FailureReason::TimeWindow);
    }
    Ok(VerifiedProof {
        thumbprint,
        jti: claims.jti,
        iat: claims.iat,
    })
}

fn decode<T: serde::de::DeserializeOwned>(part: &str) -> Option<T> {
    serde_json::from_slice(&from_base64url(part)?).ok()
}

fn thumbprint(jwk: &Jwk) -> String {
    // The members in RFC 7638 order.  Both coordinates are escaped, since at
    // this point they are still whatever the client sent.
    let quote = |value: &str| serde_json::Value::from(value).to_string();
    let canonical = format!(
        r#"{{"crv":"P-256","kty":"EC","x":{},"y":{}}}"#,
        quote(&jwk.x),
        quote(&jwk.y)
    );
    base64url(&sha256(canonical.as_bytes()))
}

/// A request URL without its query and fragment, serialised as a browser
/// serialises it.
pub fn normalize_htu(url: &str) -> Option<String> {
    let mut url = Url::parse(url).ok()?;
    url.set_fragment(None);
    url.set_query(None);
    Some(url.into())
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::{
        rand::SystemRandom,
        signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair},
    };
    use serde_json::{Value, json};

    use super::*;

    const NOW: i64 = 1_800_000_000;
    const URL: &str = "https://relay.test/v1/environments/e/connect";

    struct Client {
        key: EcdsaKeyPair,
    }

    impl Client {
        fn new() -> Self {
            Self {
                key: EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap(),
            }
        }

        fn jwk(&self) -> Value {
            let point = self.key.public_key().as_ref();
            json!({"kty": "EC", "crv": "P-256", "x": base64url(&point[1..33]), "y": base64url(&point[33..65])})
        }

        fn sign(&self, header: Value, claims: Value) -> String {
            let signed = format!(
                "{}.{}",
                base64url(header.to_string().as_bytes()),
                base64url(claims.to_string().as_bytes())
            );
            let signature = self
                .key
                .sign(&SystemRandom::new(), signed.as_bytes())
                .unwrap();
            format!("{signed}.{}", base64url(signature.as_ref()))
        }

        fn proof(&self, claims: Value) -> String {
            self.sign(
                json!({"typ": "dpop+jwt", "alg": "ES256", "jwk": self.jwk()}),
                claims,
            )
        }
    }

    fn claims() -> Value {
        json!({"htm": "POST", "htu": URL, "jti": "one", "iat": NOW, "ath": base64url(&sha256(b"token"))})
    }

    fn check(proof: &str, thumbprint: Option<&str>) -> Result<VerifiedProof, FailureReason> {
        verify(&ProofRequest {
            proof: Some(proof),
            method: "POST",
            url: &format!("{URL}?query=1#fragment"),
            now_seconds: NOW,
            thumbprint,
            access_token: Some("token"),
        })
    }

    #[test]
    fn a_proof_for_this_request_and_token_passes() {
        let client = Client::new();
        let verified = check(&client.proof(claims()), None).unwrap();
        assert_eq!(verified.jti, "one");
        assert_eq!(verified.thumbprint.len(), 43);
        assert!(check(&client.proof(claims()), Some(&verified.thumbprint)).is_ok());
        assert_eq!(verified.replay_expires_at(), NOW + 301);
    }

    #[test]
    fn each_mismatch_has_the_reason_clients_expect() {
        let client = Client::new();
        let with = |key: &str, value: Value| {
            let mut claims = claims();
            claims[key] = value;
            check(&client.proof(claims), None).unwrap_err()
        };
        assert_eq!(with("htm", "GET".into()), FailureReason::RequestMismatch);
        assert_eq!(
            with("htu", "https://relay.test/other".into()),
            FailureReason::RequestMismatch
        );
        assert_eq!(with("ath", "x".into()), FailureReason::TokenMismatch);
        assert_eq!(with("iat", (NOW - 301).into()), FailureReason::TimeWindow);
        assert_eq!(with("iat", (NOW + 301).into()), FailureReason::TimeWindow);
        assert_eq!(with("jti", "".into()), FailureReason::InvalidProof);
        assert_eq!(
            check(&client.proof(claims()), Some("another")).unwrap_err(),
            FailureReason::KeyMismatch
        );
        assert_eq!(check(" ", None).unwrap_err(), FailureReason::InvalidProof);
    }

    #[test]
    fn a_foreign_signature_and_a_private_jwk_are_refused() {
        let client = Client::new();
        let other = Client::new();
        let header = json!({"typ": "dpop+jwt", "alg": "ES256", "jwk": client.jwk()});
        assert_eq!(
            check(&other.sign(header, claims()), None).unwrap_err(),
            FailureReason::InvalidProof
        );
        let mut jwk = client.jwk();
        jwk["d"] = "AA".into();
        let header = json!({"typ": "dpop+jwt", "alg": "ES256", "jwk": jwk});
        assert_eq!(
            check(&client.sign(header, claims()), None).unwrap_err(),
            FailureReason::InvalidProof
        );
    }

    #[test]
    fn the_default_port_and_empty_path_are_normalised() {
        assert_eq!(
            normalize_htu("https://Relay.test:443?x#y").as_deref(),
            Some("https://relay.test/")
        );
        assert_eq!(normalize_htu("not a url"), None);
    }
}
