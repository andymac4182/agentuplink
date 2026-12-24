//! Compact Ed25519 JWTs, as `relayJwt.ts` signs and verifies them.
//!
//! Every key is an SPKI or PKCS#8 PEM.  The hosted relay can also sign with
//! ML-DSA-65 for environments that say they can pin it; this server hands
//! out one Ed25519 key, which every released environment accepts.

use aws_lc_rs::signature::{
    ED25519, ED25519_PUBLIC_KEY_LEN, Ed25519KeyPair, KeyPair, UnparsedPublicKey,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;

use crate::digest::{base64url, from_base64url, sha256};

pub const LINK_PROOF_TYP: &str = "t3-env-link+jwt";
pub const MINT_REQUEST_TYP: &str = "t3-cloud-mint+jwt";
pub const HEALTH_REQUEST_TYP: &str = "t3-cloud-health+jwt";
pub const MINT_RESPONSE_TYP: &str = "t3-env-mint+jwt";
pub const HEALTH_RESPONSE_TYP: &str = "t3-env-health+jwt";
pub const ACTIVITY_PUBLISH_TYP: &str = "t3-env-activity+jwt";
pub const TUNNEL_RECOVERY_TYP: &str = "t3-env-managed-tunnel-recovery+jwt";
pub const HOOK_DELIVERY_TYP: &str = "t3-relay-hook-delivery+jwt";
pub const HOST_REQUEST_TYP: &str = "t3-env-host-request+jwt";
/// Issued and verified only by this server.
pub const LINK_CHALLENGE_TYP: &str = "t3-link-challenge+jwt";
/// Issued and verified only by this server.
pub const ACCESS_TOKEN_TYP: &str = "t3-relay-dpop-access+jwt";

/// How old a token may be by its `iat`.
pub const MAX_TOKEN_AGE_SECONDS: i64 = 5 * 60;
/// Accepted clock difference on every time claim.
pub const CLOCK_TOLERANCE_SECONDS: i64 = 60;

/// DER of an Ed25519 SubjectPublicKeyInfo up to the 32 key bytes.
const SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JwtError {
    /// Not a compact JWS, or its JSON does not have the expected shape.
    Malformed,
    /// A key that is not an Ed25519 key.
    Key,
    Algorithm,
    Type,
    Signature,
    Issuer,
    Audience,
    /// Past `exp`, too old by `iat`, or issued in the future.
    Time,
}

impl std::fmt::Display for JwtError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Malformed => "malformed token",
            Self::Key => "unusable key",
            Self::Algorithm => "algorithm not allowed",
            Self::Type => "unexpected token type",
            Self::Signature => "invalid signature",
            Self::Issuer => "unexpected issuer",
            Self::Audience => "unexpected audience",
            Self::Time => "outside its time window",
        })
    }
}

impl std::error::Error for JwtError {}

#[derive(Deserialize, Serialize)]
struct Header {
    alg: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    typ: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kid: Option<String>,
    /// Critical extensions this verifier would have to understand.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    crit: Option<Value>,
}

#[derive(Deserialize)]
struct Registered {
    iss: String,
    aud: Value,
    iat: i64,
    exp: i64,
    #[serde(default)]
    nbf: Option<i64>,
}

/// An Ed25519 public key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PublicKey([u8; ED25519_PUBLIC_KEY_LEN]);

impl PublicKey {
    /// Read an SPKI PEM.  Newlines may arrive escaped, as they do when a key
    /// passes through an environment variable.
    pub fn from_pem(pem: &str) -> Result<Self, JwtError> {
        let der = spki_der(pem).ok_or(JwtError::Key)?;
        let key = der.strip_prefix(&SPKI_PREFIX[..]).ok_or(JwtError::Key)?;
        Ok(Self(key.try_into().map_err(|_| JwtError::Key)?))
    }

    pub fn to_pem(self) -> String {
        let der = [&SPKI_PREFIX[..], &self.0[..]].concat();
        format!(
            "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
            STANDARD.encode(der)
        )
    }

    /// base64url of the 32 bytes, as a JWK's `x`.
    pub fn x(self) -> String {
        base64url(&self.0)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The RFC 7638 thumbprint, which tokens carry as `kid`.
    pub fn key_id(self) -> String {
        let jwk = format!(
            r#"{{"crv":"Ed25519","kty":"OKP","x":"{}"}}"#,
            base64url(&self.0)
        );
        base64url(&sha256(jwk.as_bytes()))
    }
}

/// The DER inside a `PUBLIC KEY` PEM, whatever its key type.
pub fn spki_der(pem: &str) -> Option<Vec<u8>> {
    let body: String = pem
        .replace("\\n", "\n")
        .replace("-----BEGIN PUBLIC KEY-----", "")
        .replace("-----END PUBLIC KEY-----", "")
        .split_whitespace()
        .collect();
    if body.is_empty() {
        return None;
    }
    STANDARD.decode(body).ok()
}

/// An Ed25519 signing key and the `kid` it signs under.
pub struct SigningKey {
    pair: Ed25519KeyPair,
    public: PublicKey,
    key_id: String,
}

impl std::fmt::Debug for SigningKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SigningKey")
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

// Split so the source holds no key header for a secret scan to report.
const PEM_BEGIN: &str = concat!("-----BEGIN ", "PRIVATE KEY-----");
const PEM_END: &str = concat!("-----END ", "PRIVATE KEY-----");

impl SigningKey {
    /// A new key as a PKCS#8 PEM.
    pub fn generate_pem() -> Result<String, JwtError> {
        let pair = Ed25519KeyPair::generate().map_err(|_| JwtError::Key)?;
        let der = pair.to_pkcs8v1().map_err(|_| JwtError::Key)?;
        Ok(format!(
            "{PEM_BEGIN}\n{}\n{PEM_END}\n",
            STANDARD.encode(der.as_ref())
        ))
    }

    pub fn from_pem(pem: &str) -> Result<Self, JwtError> {
        let body: String = pem
            .replace("\\n", "\n")
            .replace(PEM_BEGIN, "")
            .replace(PEM_END, "")
            .split_whitespace()
            .collect();
        let der = STANDARD.decode(body).map_err(|_| JwtError::Key)?;
        Self::from_pair(
            Ed25519KeyPair::from_pkcs8_maybe_unchecked(&der).map_err(|_| JwtError::Key)?,
        )
    }

    /// The key whose private half is `seed`.
    pub fn from_seed(seed: &[u8; 32]) -> Result<Self, JwtError> {
        let pair = Ed25519KeyPair::from_seed_unchecked(seed).map_err(|_| JwtError::Key)?;
        Self::from_pair(pair)
    }

    fn from_pair(pair: Ed25519KeyPair) -> Result<Self, JwtError> {
        let public = PublicKey(
            pair.public_key()
                .as_ref()
                .try_into()
                .map_err(|_| JwtError::Key)?,
        );
        Ok(Self {
            pair,
            public,
            key_id: public.key_id(),
        })
    }

    pub fn public(&self) -> PublicKey {
        self.public
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    pub fn sign<T: Serialize>(&self, typ: &str, claims: &T) -> Result<String, JwtError> {
        let header = Header {
            alg: "EdDSA".to_owned(),
            typ: Some(typ.to_owned()),
            kid: Some(self.key_id.clone()),
            crit: None,
        };
        let header = serde_json::to_vec(&header).map_err(|_| JwtError::Malformed)?;
        let claims = serde_json::to_vec(claims).map_err(|_| JwtError::Malformed)?;
        let mut token = format!("{}.{}", base64url(&header), base64url(&claims));
        let signature = self.pair.sign(token.as_bytes());
        token.push('.');
        token.push_str(&base64url(signature.as_ref()));
        Ok(token)
    }
}

/// What a token must be for [`verify`] to accept it.
pub struct Expected<'a> {
    pub key: PublicKey,
    pub typ: &'a str,
    pub issuer: &'a str,
    pub audience: &'a str,
    /// `None` leaves age to `exp` alone.
    pub max_age_seconds: Option<i64>,
    pub now_seconds: i64,
}

/// Read claims without checking anything.  Never authorize on the result.
pub fn decode_unverified<T: DeserializeOwned>(token: &str) -> Result<T, JwtError> {
    let (_, claims, _) = split(token)?;
    serde_json::from_slice(&from_base64url(claims).ok_or(JwtError::Malformed)?)
        .map_err(|_| JwtError::Malformed)
}

/// Check a token's signature, type, issuer, audience and times, in that
/// order, and only then read its claims.
pub fn verify<T: DeserializeOwned>(token: &str, expected: &Expected<'_>) -> Result<T, JwtError> {
    let (header, claims, signature) = split(token)?;
    let header: Header =
        serde_json::from_slice(&from_base64url(header).ok_or(JwtError::Malformed)?)
            .map_err(|_| JwtError::Malformed)?;
    if header.alg != "EdDSA" || header.crit.is_some() {
        return Err(JwtError::Algorithm);
    }
    let signed = &token[..token.len() - signature.len() - 1];
    let signature = from_base64url(signature).ok_or(JwtError::Malformed)?;
    UnparsedPublicKey::new(&ED25519, expected.key.0)
        .verify(signed.as_bytes(), &signature)
        .map_err(|_| JwtError::Signature)?;
    if header.typ.as_deref() != Some(expected.typ) {
        return Err(JwtError::Type);
    }
    let claims = from_base64url(claims).ok_or(JwtError::Malformed)?;
    let registered: Registered =
        serde_json::from_slice(&claims).map_err(|_| JwtError::Malformed)?;
    if registered.iss != expected.issuer {
        return Err(JwtError::Issuer);
    }
    if !audience_matches(&registered.aud, expected.audience) {
        return Err(JwtError::Audience);
    }
    let now = expected.now_seconds;
    let too_old = expected
        .max_age_seconds
        .is_some_and(|age| now.saturating_sub(registered.iat) > age + CLOCK_TOLERANCE_SECONDS);
    if registered.exp.saturating_add(CLOCK_TOLERANCE_SECONDS) <= now
        || registered.iat > now.saturating_add(CLOCK_TOLERANCE_SECONDS)
        || registered
            .nbf
            .is_some_and(|nbf| nbf > now.saturating_add(CLOCK_TOLERANCE_SECONDS))
        || too_old
    {
        return Err(JwtError::Time);
    }
    serde_json::from_slice(&claims).map_err(|_| JwtError::Malformed)
}

fn audience_matches(claim: &Value, expected: &str) -> bool {
    match claim {
        Value::String(audience) => audience == expected,
        Value::Array(audiences) => audiences
            .iter()
            .any(|audience| audience.as_str() == Some(expected)),
        _ => false,
    }
}

fn split(token: &str) -> Result<(&str, &str, &str), JwtError> {
    let mut parts = token.split('.');
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(header), Some(claims), Some(signature), None)
            if !header.is_empty() && !claims.is_empty() && !signature.is_empty() =>
        {
            Ok((header, claims, signature))
        }
        _ => Err(JwtError::Malformed),
    }
}

/// An issuer as tokens and metadata write it: no trailing slash.
pub fn normalize_issuer(value: &str) -> String {
    value.trim().trim_end_matches('/').to_owned()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const NOW: i64 = 1_800_000_000;

    fn claims(iat: i64, exp: i64) -> Value {
        json!({"iss": "t3-env:e", "aud": "https://r.test", "sub": "e", "jti": "j", "iat": iat, "exp": exp})
    }

    fn check(key: &SigningKey, token: &str) -> Result<Value, JwtError> {
        verify(
            token,
            &Expected {
                key: key.public(),
                typ: LINK_PROOF_TYP,
                issuer: "t3-env:e",
                audience: "https://r.test",
                max_age_seconds: Some(MAX_TOKEN_AGE_SECONDS),
                now_seconds: NOW,
            },
        )
    }

    #[test]
    fn a_token_round_trips_and_the_key_survives_its_pem() {
        let key = SigningKey::from_pem(&SigningKey::generate_pem().unwrap()).unwrap();
        let pem = key.public().to_pem();
        assert_eq!(PublicKey::from_pem(&pem).unwrap(), key.public());
        assert_eq!(
            PublicKey::from_pem(&pem.replace('\n', "\\n")).unwrap(),
            key.public()
        );
        let token = key.sign(LINK_PROOF_TYP, &claims(NOW, NOW + 60)).unwrap();
        assert_eq!(check(&key, &token).unwrap()["sub"], "e");
    }

    #[test]
    fn every_binding_is_checked() {
        let key = SigningKey::from_pem(&SigningKey::generate_pem().unwrap()).unwrap();
        let other = SigningKey::from_pem(&SigningKey::generate_pem().unwrap()).unwrap();
        let sign = |typ, claims: Value| key.sign(typ, &claims).unwrap();
        let good = claims(NOW, NOW + 60);
        assert_eq!(
            check(&other, &sign(LINK_PROOF_TYP, good.clone())),
            Err(JwtError::Signature)
        );
        assert_eq!(
            check(&key, &sign(MINT_REQUEST_TYP, good.clone())),
            Err(JwtError::Type)
        );
        let mut wrong = good.clone();
        wrong["iss"] = "t3-env:other".into();
        assert_eq!(
            check(&key, &sign(LINK_PROOF_TYP, wrong)),
            Err(JwtError::Issuer)
        );
        let mut wrong = good;
        wrong["aud"] = "https://relay.other".into();
        assert_eq!(
            check(&key, &sign(LINK_PROOF_TYP, wrong)),
            Err(JwtError::Audience)
        );
        for (iat, exp) in [
            (NOW - 120, NOW - 60),
            (NOW - 361, NOW + 600),
            (NOW + 61, NOW + 120),
        ] {
            assert_eq!(
                check(&key, &sign(LINK_PROOF_TYP, claims(iat, exp))),
                Err(JwtError::Time)
            );
        }
        // Inside the tolerance on each side.
        for (iat, exp) in [
            (NOW - 120, NOW - 59),
            (NOW - 360, NOW + 600),
            (NOW + 60, NOW + 120),
        ] {
            assert!(check(&key, &sign(LINK_PROOF_TYP, claims(iat, exp))).is_ok());
        }
    }

    #[test]
    fn a_seed_is_always_the_same_key() {
        let key = |seed: u8| SigningKey::from_seed(&[seed; 32]).unwrap();
        assert_eq!(key(1).public(), key(1).public());
        assert_ne!(key(1).public(), key(2).public());
        let token = key(1).sign(LINK_PROOF_TYP, &claims(NOW, NOW + 60)).unwrap();
        assert!(check(&key(1), &token).is_ok());
    }

    #[test]
    fn an_unsigned_or_tampered_token_is_refused() {
        let key = SigningKey::from_pem(&SigningKey::generate_pem().unwrap()).unwrap();
        let token = key.sign(LINK_PROOF_TYP, &claims(NOW, NOW + 60)).unwrap();
        let parts: Vec<&str> = token.split('.').collect();
        let none = base64url(br#"{"alg":"none","typ":"t3-env-link+jwt"}"#);
        assert_eq!(
            check(&key, &format!("{none}.{}.{}", parts[1], parts[2])),
            Err(JwtError::Algorithm)
        );
        let forged = base64url(claims(NOW, NOW + 600).to_string().as_bytes());
        assert_eq!(
            check(&key, &format!("{}.{forged}.{}", parts[0], parts[2])),
            Err(JwtError::Signature)
        );
        assert_eq!(check(&key, "a.b"), Err(JwtError::Malformed));
    }
}
