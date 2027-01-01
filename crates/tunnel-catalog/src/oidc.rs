use crate::{AuthenticatedConsumer, Catalog, CatalogError};
use arc_swap::ArcSwap;
use chrono::{DateTime, Utc};
use jsonwebtoken::{
    Algorithm, AlgorithmFamily, DecodingKey, DecodingKeyKind, Validation, decode, decode_header,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{cell::RefCell, collections::BTreeSet, error::Error, fmt, sync::Arc, time::Duration};
use tokio::{sync::watch, time::Instant};
use uuid::Uuid;

/// Smallest RSA modulus accepted for RS256, in bits.  This is the floor that
/// `ring` enforced for jsonwebtoken 9 (`RSA_PKCS1_2048_8192_SHA256`); the
/// RustCrypto backend used by jsonwebtoken 10 has no minimum, so the verifier
/// keeps the bound itself.
const RSA_MIN_MODULUS_BITS: usize = 2048;
/// Largest RSA modulus accepted for RS256, in bits.  This is
/// `RsaPublicKey::MAX_SIZE` in the RustCrypto backend, which would otherwise
/// reject a larger key on every token instead of once at configuration time.
const RSA_MAX_MODULUS_BITS: usize = 4096;
/// The RustCrypto verifier accepts public exponents up to 2^33 - 1.
const RSA_MAX_PUBLIC_EXPONENT_BITS: usize = 33;
/// A raw Ed25519 public key is exactly 32 bytes (RFC 8032, section 5.1.5).
const ED25519_PUBLIC_KEY_LEN: usize = 32;

/// A public verification key approved by operator configuration.  Keys are
/// indexed by `kid` and algorithm; a JWT cannot select an unconfigured key or
/// downgrade from RS256/EdDSA to another algorithm.
#[derive(Clone)]
pub struct ApprovedJwk {
    pub kid: String,
    pub algorithm: Algorithm,
    key: DecodingKey,
}

impl fmt::Debug for ApprovedJwk {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ApprovedJwk")
            .field("kid", &self.kid)
            .field("algorithm", &self.algorithm)
            .finish_non_exhaustive()
    }
}

impl ApprovedJwk {
    /// Approve an RSA public key for RS256 from PEM (`PUBLIC KEY` or
    /// `RSA PUBLIC KEY`).  The modulus must be 2048..=4096 bits with an odd
    /// public exponent of at least 3; private keys and other key types are
    /// rejected.
    pub fn from_rsa_pem(kid: impl Into<String>, pem: &[u8]) -> Result<Self, OidcError> {
        let kid = non_empty(kid.into(), "OIDC key id")?;
        let key = DecodingKey::from_rsa_pem(pem).map_err(|_| OidcError::InvalidConfiguration)?;
        check_key_for_algorithm(&key, Algorithm::RS256)?;
        Ok(Self {
            kid,
            algorithm: Algorithm::RS256,
            key,
        })
    }

    /// Approve a raw 32-byte Ed25519 public key (RFC 8032), such as
    /// `rcgen::KeyPair::public_key_raw`, for EdDSA.  Any other length is
    /// rejected here because the verifier would otherwise truncate a longer
    /// encoding or panic on a shorter one at request time.
    pub fn from_ed25519_der(kid: impl Into<String>, der: &[u8]) -> Result<Self, OidcError> {
        let kid = non_empty(kid.into(), "OIDC key id")?;
        let key = DecodingKey::from_ed_der(der);
        check_key_for_algorithm(&key, Algorithm::EdDSA)?;
        Ok(Self {
            kid,
            algorithm: Algorithm::EdDSA,
            key,
        })
    }

    /// Build a key from a caller that already parsed a trusted static key.
    /// Only RS256 and EdDSA are accepted, even if a caller passes another
    /// `jsonwebtoken` algorithm value, and the key material must belong to
    /// that algorithm's family: an HMAC secret or Ed25519 key can never be
    /// approved as an RS256 key, nor an RSA key as an EdDSA key.
    pub fn from_decoding_key(
        kid: impl Into<String>,
        algorithm: Algorithm,
        key: DecodingKey,
    ) -> Result<Self, OidcError> {
        if !matches!(algorithm, Algorithm::RS256 | Algorithm::EdDSA) {
            return Err(OidcError::DisallowedAlgorithm);
        }
        let kid = non_empty(kid.into(), "OIDC key id")?;
        check_key_for_algorithm(&key, algorithm)?;
        Ok(Self {
            kid,
            algorithm,
            key,
        })
    }
}

/// The consumer token clock leeway a relay applies by default (M7-C174).
///
/// Consumer tokens come from external issuers whose clocks the deployment
/// does not discipline, so this is not the cluster-internal skew bound. It
/// tolerates an issuer clock *ahead* of the relay's: it applies to `nbf`
/// only. `exp` is always strict, so no leeway stretches a credential or a
/// stream deadline (coordinator decision under the owner's delegation,
/// 2026-09-27).
pub const DEFAULT_OIDC_LEEWAY_SECONDS: u64 = 60;

/// The largest consumer token leeway a verifier accepts (M7-C174).
pub const MAX_OIDC_LEEWAY_SECONDS: u64 = 60;

#[derive(Clone, Debug)]
pub struct OidcConfig {
    pub issuer: String,
    pub audiences: Vec<String>,
    pub approved_keys: Vec<ApprovedJwk>,
    /// Scopes that every accepted token must carry.  A route can require an
    /// additional scope with `authenticate_for_scope`.
    pub required_scopes: BTreeSet<String>,
    pub leeway_seconds: u64,
    pub max_token_bytes: usize,
}

impl OidcConfig {
    pub fn new(
        issuer: impl Into<String>,
        audiences: impl IntoIterator<Item = String>,
        approved_keys: Vec<ApprovedJwk>,
    ) -> Result<Self, OidcError> {
        let issuer = non_empty(issuer.into(), "OIDC issuer")?;
        let audiences: Vec<String> = audiences
            .into_iter()
            .map(|value| value.trim().to_owned())
            .collect();
        if audiences.iter().any(String::is_empty) || approved_keys.is_empty() {
            return Err(OidcError::InvalidConfiguration);
        }
        let mut kids = BTreeSet::new();
        for key in &approved_keys {
            if key.kid.trim().is_empty() || !kids.insert(key.kid.clone()) {
                return Err(OidcError::InvalidConfiguration);
            }
            if !matches!(key.algorithm, Algorithm::RS256 | Algorithm::EdDSA) {
                return Err(OidcError::DisallowedAlgorithm);
            }
        }
        Ok(Self {
            issuer,
            audiences,
            approved_keys,
            required_scopes: BTreeSet::new(),
            leeway_seconds: DEFAULT_OIDC_LEEWAY_SECONDS,
            max_token_bytes: 32 * 1024,
        })
    }

    pub fn with_required_scopes(
        mut self,
        required_scopes: impl IntoIterator<Item = String>,
    ) -> Result<Self, OidcError> {
        let scopes: BTreeSet<_> = required_scopes
            .into_iter()
            .map(|scope| scope.trim().to_owned())
            .collect();
        if scopes.iter().any(String::is_empty) {
            return Err(OidcError::InvalidConfiguration);
        }
        self.required_scopes = scopes;
        Ok(self)
    }

    pub fn with_leeway_seconds(mut self, seconds: u64) -> Self {
        self.leeway_seconds = seconds;
        self
    }
}

const MAX_OIDC_REFRESH_VALID_FOR: Duration = Duration::from_secs(24 * 60 * 60);

/// One immutable set of keys and its monotonic freshness deadline.  A
/// refresh swaps this value through `ArcSwap`, so a verifier never sees
/// a partially updated JWKS set.
#[derive(Debug)]
struct OidcKeySnapshot {
    keys: Arc<[ApprovedJwk]>,
    expires_at: Option<Instant>,
}

#[derive(Clone)]
enum OidcKeySource {
    Provider(Arc<dyn crate::CallerAuthenticator>),
    Static(Arc<OidcKeySnapshot>),
    Refreshable {
        snapshot: Arc<ArcSwap<OidcKeySnapshot>>,
        _closed: watch::Receiver<()>,
    },
}

/// Publishes complete, short-lived key snapshots to one or more shared
/// [`OidcVerifier`] clones.  The caller owns fetching and validating its
/// trusted JWKS URLs.  This publisher only accepts an already complete set of
/// approved keys and never accepts token-provided key material.
#[derive(Clone, Debug)]
pub struct OidcKeyPublisher {
    snapshot: Arc<ArcSwap<OidcKeySnapshot>>,
    closed_signal: watch::Sender<()>,
    valid_for: Duration,
}

impl OidcKeyPublisher {
    /// Atomically replace the current remote key set.  An invalid update is
    /// rejected before the published key set or its freshness deadline changes.
    pub fn replace(&self, keys: Vec<ApprovedJwk>) -> Result<(), OidcError> {
        validate_key_set(&keys, true)?;
        let snapshot = Arc::new(OidcKeySnapshot {
            keys: Arc::from(keys.into_boxed_slice()),
            expires_at: Some(Instant::now() + self.valid_for),
        });
        if self.closed_signal.is_closed() {
            return Err(OidcError::InvalidConfiguration);
        }
        self.snapshot.store(snapshot);
        Ok(())
    }

    /// Resolves when every shared verifier clone has been dropped.  A JWKS
    /// refresh task can select this future beside its fetch interval and stop
    /// without owning a cancellation lock or a detached task.
    pub async fn closed(&self) {
        self.closed_signal.closed().await;
    }
}

/// Verified tokens one worker thread remembers. The table is direct-mapped,
/// so a new token replaces the old one in its slot and memory stays bounded.
const VERIFIED_SLOTS: usize = 128;
/// Claims with more scopes, or a longer token, are verified every time. Each
/// scope is its own allocation, so both limits are needed to keep one entry
/// within about 16 KiB and one thread's table within about 2 MiB.
const VERIFIED_MAX_TOKEN_BYTES: usize = 8 * 1024;
const VERIFIED_MAX_SCOPES: usize = 64;

/// The claims of a token whose signature, issuer, audience and `nbf` this
/// thread already checked. The entry holds a digest, never the token.
struct VerifiedToken {
    digest: [u8; 32],
    /// The exact key set of the exact verifier. Holding it keeps its address
    /// from being reused, so a refresh or another verifier never matches.
    snapshot: Arc<OidcKeySnapshot>,
    verified_at: DateTime<Utc>,
    claims: ValidatedClaims,
}

// Keep direct mapping and replacement, but allocate the claims only for
// occupied slots. Most workers see very few distinct tokens. Indices do
// not move on replacement, and the table never removes individual entries.
struct VerifiedTable {
    positions: [u8; VERIFIED_SLOTS],
    entries: Vec<VerifiedToken>,
}

impl VerifiedTable {
    const EMPTY: u8 = u8::MAX;

    const fn new() -> Self {
        assert!(VERIFIED_SLOTS <= Self::EMPTY as usize);
        Self {
            positions: [Self::EMPTY; VERIFIED_SLOTS],
            entries: Vec::new(),
        }
    }

    fn get(&self, slot: usize) -> Option<&VerifiedToken> {
        self.entries.get(usize::from(self.positions[slot]))
    }

    fn insert(&mut self, token: VerifiedToken) {
        let index = &mut self.positions[verified_slot(&token.digest)];
        if *index == Self::EMPTY {
            if self.entries.is_empty() {
                self.entries.reserve_exact(1);
            }
            *index = self.entries.len() as u8;
            self.entries.push(token);
        } else {
            self.entries[usize::from(*index)] = token;
        }
    }
}

thread_local! {
    static VERIFIED: RefCell<VerifiedTable> = const { RefCell::new(VerifiedTable::new()) };
}

fn verified_slot(digest: &[u8; 32]) -> usize {
    usize::from(digest[0]) % VERIFIED_SLOTS
}

impl VerifiedToken {
    /// Only the fixed facts are reused. A clock that moved back repeats the
    /// whole check, and `exp` is compared again on every call.
    fn find(digest: &[u8; 32], snapshot: &Arc<OidcKeySnapshot>) -> Option<ValidatedClaims> {
        VERIFIED.with_borrow(|slots| {
            slots
                .get(verified_slot(digest))
                .filter(|entry| {
                    entry.digest == *digest
                        && Arc::ptr_eq(&entry.snapshot, snapshot)
                        && Utc::now() >= entry.verified_at
                })
                .map(|entry| entry.claims.clone())
        })
    }

    fn remember(self) {
        VERIFIED.with_borrow_mut(|slots| slots.insert(self));
    }
}

#[derive(Clone)]
pub struct OidcVerifier {
    config: Arc<OidcConfig>,
    key_source: OidcKeySource,
}

impl fmt::Debug for OidcVerifier {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OidcVerifier")
            .field("issuer", &self.config.issuer)
            .field("audiences", &self.config.audiences)
            .field("approved_key_count", &self.config.approved_keys.len())
            .field("required_scopes", &self.config.required_scopes)
            .finish()
    }
}

impl OidcVerifier {
    /// Bind one host verifier to an issuer namespace and audience. This
    /// path never tries JWT validation or cached JWT claims on failure.
    /// No signing keys are needed. The catalog still checks membership,
    /// service grants, tenant selection, scope and expiry.
    pub fn from_authenticator(
        issuer: impl Into<String>,
        audience: impl Into<String>,
        authenticator: impl crate::CallerAuthenticator,
    ) -> Result<Self, OidcError> {
        let issuer = issuer.into();
        let audience = audience.into();
        if !crate::types::valid_principal_identity(&issuer, &audience)
            || issuer.trim() != issuer
            || audience.trim() != audience
        {
            return Err(OidcError::InvalidConfiguration);
        }
        Ok(Self {
            config: Arc::new(OidcConfig {
                issuer,
                audiences: vec![audience],
                approved_keys: Vec::new(),
                required_scopes: BTreeSet::new(),
                leeway_seconds: 0,
                max_token_bytes: 32 * 1024,
            }),
            key_source: OidcKeySource::Provider(Arc::new(authenticator)),
        })
    }

    pub fn new(config: OidcConfig) -> Result<Self, OidcError> {
        validate_config(&config)?;
        let snapshot = Arc::new(OidcKeySnapshot {
            keys: Arc::from(config.approved_keys.clone().into_boxed_slice()),
            expires_at: None,
        });
        Ok(Self {
            config: Arc::new(config),
            key_source: OidcKeySource::Static(snapshot),
        })
    }

    /// Construct a verifier whose RSA verification keys can be replaced by a
    /// trusted JWKS refresh task.  Remote refresh deliberately accepts RS256
    /// only.  The issuer, audiences and scope policy remain immutable in the
    /// supplied config and all key sets are replaced as complete snapshots.
    pub fn new_refreshable(
        config: OidcConfig,
        valid_for: std::time::Duration,
    ) -> Result<(Self, OidcKeyPublisher), OidcError> {
        validate_config(&config)?;
        validate_refresh_duration(valid_for)?;
        validate_key_set(&config.approved_keys, true)?;
        let snapshot = Arc::new(OidcKeySnapshot {
            keys: Arc::from(config.approved_keys.clone().into_boxed_slice()),
            expires_at: Some(Instant::now() + valid_for),
        });
        let snapshot = Arc::new(ArcSwap::from(snapshot));
        let (closed_signal, receiver) = watch::channel(());
        let verifier = Self {
            config: Arc::new(config),
            key_source: OidcKeySource::Refreshable {
                snapshot: Arc::clone(&snapshot),
                _closed: receiver,
            },
        };
        let publisher = OidcKeyPublisher {
            snapshot,
            closed_signal,
            valid_for,
        };
        Ok((verifier, publisher))
    }

    /// Return the immutable policy configuration.  In refreshable mode,
    /// `approved_keys` is the bootstrap snapshot only.  Runtime signature
    /// trust comes from the current immutable `ArcSwap` snapshot;
    /// callers must not use this accessor to inspect dynamic keys.
    pub fn config(&self) -> &OidcConfig {
        &self.config
    }

    /// Validate the `Authorization: Bearer` value and return its durable
    /// claims.  This method never logs or includes the bearer in an error.
    pub fn validate_bearer(&self, authorization: &str) -> Result<ValidatedClaims, OidcError> {
        let token = bearer_token(authorization)?;
        if token.len() > self.config.max_token_bytes {
            return Err(OidcError::InvalidToken);
        }
        self.validate_token(token)
    }

    /// Validate a raw token.  Callers should normally use
    /// `validate_bearer` so the route cannot accidentally accept another
    /// credential scheme.
    pub fn validate_token(&self, token: &str) -> Result<ValidatedClaims, OidcError> {
        let claims = self.validate_token_claims(token)?;
        self.require_configured_scopes(&claims)?;
        Ok(claims)
    }

    /// Whether `token` says that one of this verifier's keys signed it.  It
    /// chooses between verifiers and proves nothing.
    #[must_use]
    pub fn names_key_of(&self, token: &str) -> bool {
        token.len() <= self.config.max_token_bytes
            && self.signing_key_id(token).is_ok_and(|(kid, _)| {
                self.current_key_snapshot()
                    .is_ok_and(|snapshot| snapshot.keys.iter().any(|key| key.kid == kid))
            })
    }

    /// Every configured scope must be present.
    fn require_configured_scopes(&self, claims: &ValidatedClaims) -> Result<(), OidcError> {
        if self
            .config
            .required_scopes
            .iter()
            .all(|scope| claims.scopes.contains(scope))
        {
            Ok(())
        } else {
            Err(OidcError::InsufficientScope)
        }
    }

    /// [`OidcVerifier::validate_token`] without the configured-scope check,
    /// so [`OidcVerifier::authenticate_access`] can defer scope refusals until
    /// the identity and expiry checks have completed.
    ///
    /// A caller usually sends one token with many requests. The signature is
    /// verified once per thread and key set. Expiry is checked here on every
    /// call. The caller still resolves the user and grant in the catalog.
    fn validate_token_claims(&self, token: &str) -> Result<ValidatedClaims, OidcError> {
        if token.is_empty() || token.len() > self.config.max_token_bytes {
            return Err(OidcError::InvalidToken);
        }
        if let OidcKeySource::Provider(provider) = &self.key_source {
            // A combined header, whitespace or a second scheme must never
            // be interpreted as an opaque credential by a permissive host.
            if !token.bytes().all(|b| b.is_ascii_graphic() && b != b',') {
                return Err(OidcError::InvalidToken);
            }
            return provider
                .verify(token, &self.config.issuer, &self.config.audiences[0])
                .ok_or(OidcError::InvalidToken)?
                .claims(&self.config.issuer);
        }
        let Ok(snapshot) = self.current_key_snapshot() else {
            // Name a malformed token before the missing keys.
            self.signing_key_id(token)?;
            return Err(OidcError::UnknownKey);
        };
        let digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        if let Some(claims) = VerifiedToken::find(&digest, &snapshot) {
            if claims.expires_at <= Utc::now() {
                return Err(OidcError::ClaimsRejected);
            }
            return Ok(claims);
        }
        let verified_at = Utc::now();
        let claims = self.verify_token_claims(token, &snapshot)?;
        if token.len() <= VERIFIED_MAX_TOKEN_BYTES && claims.scopes.len() <= VERIFIED_MAX_SCOPES {
            VerifiedToken {
                digest,
                snapshot,
                verified_at,
                claims: claims.clone(),
            }
            .remember();
        }
        Ok(claims)
    }

    /// The key and algorithm an unverified token header names.
    fn signing_key_id(&self, token: &str) -> Result<(String, Algorithm), OidcError> {
        let header = decode_header(token).map_err(|_| OidcError::InvalidToken)?;
        if !matches!(header.alg, Algorithm::RS256 | Algorithm::EdDSA) {
            return Err(OidcError::DisallowedAlgorithm);
        }
        if self.key_source.is_refreshable() && header.alg != Algorithm::RS256 {
            return Err(OidcError::DisallowedAlgorithm);
        }
        let kid = header.kid.ok_or(OidcError::MissingKeyId)?;
        Ok((kid, header.alg))
    }

    fn verify_token_claims(
        &self,
        token: &str,
        snapshot: &OidcKeySnapshot,
    ) -> Result<ValidatedClaims, OidcError> {
        let (kid, algorithm) = self.signing_key_id(token)?;
        let approved = snapshot
            .keys
            .iter()
            .find(|key| key.kid == kid && key.algorithm == algorithm)
            .ok_or(OidcError::UnknownKey)?;

        let mut validation = Validation::new(approved.algorithm);
        validation.set_issuer(&[self.config.issuer.as_str()]);
        let audiences = self
            .config
            .audiences
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>();
        validation.set_audience(&audiences);
        // M7-C174 (coordinator decision, 2026-09-27): the leeway tolerates an
        // issuer or client clock *ahead* of this relay's, so it applies to
        // `nbf` only. jsonwebtoken's single `leeway` covers `exp` too, so
        // `exp` is checked below, strictly, instead.
        validation.leeway = self.config.leeway_seconds;
        validation.validate_exp = false;
        validation.validate_nbf = true;
        validation.required_spec_claims.clear();
        validation.required_spec_claims.insert("exp".to_owned());
        validation.required_spec_claims.insert("iss".to_owned());
        validation.required_spec_claims.insert("sub".to_owned());
        validation.required_spec_claims.insert("aud".to_owned());

        let decoded = decode::<Claims>(token, &approved.key, &validation).map_err(|error| {
            use jsonwebtoken::errors::ErrorKind;
            match error.kind() {
                ErrorKind::ExpiredSignature
                | ErrorKind::ImmatureSignature
                | ErrorKind::InvalidIssuer
                | ErrorKind::InvalidAudience
                | ErrorKind::InvalidSubject => OidcError::ClaimsRejected,
                _ => OidcError::InvalidToken,
            }
        })?;
        if !snapshot.is_fresh() {
            return Err(OidcError::UnknownKey);
        }
        if decoded.claims.sub.trim().is_empty() || decoded.claims.iss != self.config.issuer {
            return Err(OidcError::ClaimsRejected);
        }
        let exp = i64::try_from(decoded.claims.exp).map_err(|_| OidcError::InvalidToken)?;
        let expires_at = DateTime::<Utc>::from_timestamp(exp, 0).ok_or(OidcError::InvalidToken)?;
        // `exp` is strict, with no leeway: the same instant every dispatching
        // route and stream deadline uses.
        if expires_at <= Utc::now() {
            return Err(OidcError::ClaimsRejected);
        }
        let scopes = decoded
            .claims
            .scope
            .as_deref()
            .unwrap_or_default()
            .split_whitespace()
            .filter(|scope| !scope.is_empty())
            .map(str::to_owned)
            .collect::<BTreeSet<_>>();
        Ok(ValidatedClaims {
            issuer: decoded.claims.iss,
            subject: decoded.claims.sub,
            scopes,
            expires_at,
        })
    }

    /// Who a request says it is from, proven by the token's signature alone.
    ///
    /// It asks no catalog, so a request can be judged before it takes a place
    /// on the relay, and one without a valid token never holds a place. The
    /// check is made at once: it takes 20 to 40 us for a new token, and any
    /// line for it could be filled with forged ones.
    ///
    /// The claims are not an identity yet: [`OidcVerifier::resolve_for_scope`]
    /// or [`OidcVerifier::resolve_for_service`] reads that. The scopes are
    /// judged there too, so a missing one is named only to a known consumer.
    ///
    /// A request that waited asks again: a key that was taken back and a token
    /// that has expired since are refused then.
    pub fn identify(&self, authorization: &str) -> Result<ValidatedClaims, OidcError> {
        self.validate_token_claims(bearer_token(authorization)?)
    }

    /// Whether these claims hold every scope that such a request needs. This
    /// says nothing yet about whether the deployment knows the consumer.
    #[must_use]
    pub fn holds_scopes(&self, claims: &ValidatedClaims, required_scope: Option<&str>) -> bool {
        self.require_configured_scopes(claims).is_ok()
            && required_scope.is_none_or(|scope| claims.scopes.contains(scope))
    }

    /// The consumer that [`OidcVerifier::identify`] proved.
    pub async fn resolve(
        &self,
        catalog: &dyn Catalog,
        claims: ValidatedClaims,
        tenant_id: Option<Uuid>,
    ) -> Result<AuthenticatedConsumer, OidcError> {
        self.resolve_access(catalog, claims, tenant_id, None, None)
            .await
            .map(|(access, _)| access.consumer)
    }

    /// [`OidcVerifier::authenticate_for_scope`] for claims that
    /// [`OidcVerifier::identify`] returned.
    pub async fn resolve_for_scope(
        &self,
        catalog: &dyn Catalog,
        claims: ValidatedClaims,
        tenant_id: Option<Uuid>,
        required_scope: &str,
    ) -> Result<ValidatedAccessToken, OidcError> {
        let scope = non_empty(required_scope.to_owned(), "OIDC scope")?;
        self.resolve_access(catalog, claims, tenant_id, Some(&scope), None)
            .await
            .map(|(access, _)| access)
    }

    /// [`OidcVerifier::authenticate_for_service`] for claims that
    /// [`OidcVerifier::identify`] returned.
    pub async fn resolve_for_service(
        &self,
        catalog: &dyn Catalog,
        claims: ValidatedClaims,
        tenant_id: Option<Uuid>,
        query: crate::ServiceQuery<'_>,
    ) -> Result<(ValidatedAccessToken, Option<crate::ServiceRead>), OidcError> {
        let scope = non_empty(query.operation().to_owned(), "OIDC scope")?;
        self.resolve_access(catalog, claims, tenant_id, Some(&scope), Some(query))
            .await
    }

    /// Validate and resolve a consumer identity for a tenant.  The tenant
    /// hint is checked against the catalog; no JWT tenant claim is trusted.
    pub async fn authenticate(
        &self,
        catalog: &dyn Catalog,
        authorization: &str,
        tenant_id: Option<Uuid>,
    ) -> Result<AuthenticatedConsumer, OidcError> {
        Ok(self
            .authenticate_access(catalog, authorization, tenant_id, None, None)
            .await?
            .0
            .consumer)
    }

    /// Route helper for explicit capability scopes, such as `echo:invoke`.
    /// The catalog grant remains a separate required check.
    pub async fn authenticate_for_scope(
        &self,
        catalog: &dyn Catalog,
        authorization: &str,
        tenant_id: Option<Uuid>,
        required_scope: &str,
    ) -> Result<ValidatedAccessToken, OidcError> {
        let required_scope = non_empty(required_scope.to_owned(), "OIDC scope")?;
        self.authenticate_access(
            catalog,
            authorization,
            tenant_id,
            Some(&required_scope),
            None,
        )
        .await
        .map(|(v, _)| v)
    }

    /// Authenticate for the service's operation. A supporting catalog may
    /// read the exact device and grant, or prefetch candidates for the
    /// relay. The selected group member always needs its own fresh read.
    pub async fn authenticate_for_service(
        &self,
        catalog: &dyn Catalog,
        authorization: &str,
        tenant_id: Option<Uuid>,
        query: crate::ServiceQuery<'_>,
    ) -> Result<(ValidatedAccessToken, Option<crate::ServiceRead>), OidcError> {
        let scope = non_empty(query.operation().to_owned(), "OIDC scope")?;
        self.authenticate_access(catalog, authorization, tenant_id, Some(&scope), Some(query))
            .await
    }

    async fn authenticate_access(
        &self,
        catalog: &dyn Catalog,
        authorization: &str,
        tenant_id: Option<Uuid>,
        required_scope: Option<&str>,
        query: Option<crate::ServiceQuery<'_>>,
    ) -> Result<(ValidatedAccessToken, Option<crate::ServiceRead>), OidcError> {
        let claims = self.validate_token_claims(bearer_token(authorization)?)?;
        self.resolve_access(catalog, claims, tenant_id, required_scope, query)
            .await
    }

    async fn resolve_access(
        &self,
        catalog: &dyn Catalog,
        claims: ValidatedClaims,
        tenant_id: Option<Uuid>,
        required_scope: Option<&str>,
        query: Option<crate::ServiceQuery<'_>>,
    ) -> Result<(ValidatedAccessToken, Option<crate::ServiceRead>), OidcError> {
        // Only a signed token with every required scope can request a
        // service read. An insufficient scope still takes the identity-only
        // path. Defer that refusal until identity and expiry are checked.
        let scoped = self.holds_scopes(&claims, required_scope);
        let resolved = if let Some(query) = query.filter(|_| scoped) {
            catalog
                .resolve_consumer_for_service(
                    &claims.issuer,
                    &claims.subject,
                    tenant_id,
                    query,
                    Utc::now(),
                )
                .await
        } else {
            catalog
                .resolve_consumer(&claims.issuer, &claims.subject, tenant_id)
                .await
                .map(|v| v.map(|consumer| (consumer, None)))
        };
        let (consumer, candidates) = resolved
            .map_err(OidcError::Catalog)?
            .ok_or(OidcError::UnknownConsumer)?;
        Ok((
            claims.bind_consumer(consumer, scoped, Utc::now())?,
            candidates,
        ))
    }
}

impl ValidatedClaims {
    /// Who this is, for sharing the relay's places between callers before
    /// the catalog has said more.
    #[must_use]
    pub fn caller(&self) -> CallerKey {
        let mut hash = Sha256::new();
        for part in [&self.issuer, &self.subject] {
            hash.update((part.len() as u64).to_be_bytes());
            hash.update(part.as_bytes());
        }
        let digest: [u8; 32] = hash.finalize().into();
        let mut key = [0; 16];
        key.copy_from_slice(&digest[..16]);
        CallerKey(key)
    }

    // The catalog lookup is an await boundary. A token that expired
    // while it was in flight cannot create a usable relay identity.
    fn bind_consumer(
        self,
        consumer: AuthenticatedConsumer,
        scoped: bool,
        at: DateTime<Utc>,
    ) -> Result<ValidatedAccessToken, OidcError> {
        if at >= self.expires_at {
            return Err(OidcError::ClaimsRejected);
        }
        // M6-C53: only an identified, unexpired consumer gets a 403.
        if !scoped {
            return Err(OidcError::InsufficientScope);
        }
        Ok(ValidatedAccessToken {
            consumer,
            issuer: self.issuer,
            subject: self.subject,
            scopes: self.scopes,
            expires_at: self.expires_at,
        })
    }
}

impl OidcKeySource {
    fn is_refreshable(&self) -> bool {
        matches!(self, Self::Refreshable { .. })
    }
}

impl OidcKeySnapshot {
    fn is_fresh(&self) -> bool {
        self.expires_at
            .is_none_or(|expires_at| Instant::now() < expires_at)
    }
}

impl OidcVerifier {
    fn current_key_snapshot(&self) -> Result<Arc<OidcKeySnapshot>, OidcError> {
        let snapshot = match &self.key_source {
            OidcKeySource::Provider(_) => return Err(OidcError::UnknownKey),
            OidcKeySource::Static(snapshot) => Arc::clone(snapshot),
            OidcKeySource::Refreshable { snapshot, .. } => snapshot.load_full(),
        };
        if snapshot.is_fresh() {
            Ok(snapshot)
        } else {
            // An expired refreshable snapshot is deliberately indistinguishable
            // from a missing kid.  The verifier never falls back to bootstrap keys
            // after the remote freshness deadline.
            Err(OidcError::UnknownKey)
        }
    }
}

fn validate_config(config: &OidcConfig) -> Result<(), OidcError> {
    if config.issuer.trim().is_empty()
        || config.audiences.is_empty()
        || config
            .audiences
            .iter()
            .any(|audience| audience.trim().is_empty())
        || config.leeway_seconds > MAX_OIDC_LEEWAY_SECONDS
        || !(256..=128 * 1024).contains(&config.max_token_bytes)
    {
        return Err(OidcError::InvalidConfiguration);
    }
    validate_key_set(&config.approved_keys, false)
}

fn validate_key_set(keys: &[ApprovedJwk], remote_only: bool) -> Result<(), OidcError> {
    if keys.is_empty() || keys.len() > 32 {
        return Err(OidcError::InvalidConfiguration);
    }
    let mut kids = BTreeSet::new();
    for key in keys {
        if key.kid.trim().is_empty()
            || !matches!(key.algorithm, Algorithm::RS256 | Algorithm::EdDSA)
            || !kids.insert(key.kid.clone())
        {
            return Err(OidcError::InvalidConfiguration);
        }
        if remote_only && key.algorithm != Algorithm::RS256 {
            return Err(OidcError::DisallowedAlgorithm);
        }
    }
    Ok(())
}

fn validate_refresh_duration(valid_for: Duration) -> Result<(), OidcError> {
    if valid_for.is_zero() || valid_for > MAX_OIDC_REFRESH_VALID_FOR {
        Err(OidcError::InvalidConfiguration)
    } else {
        Ok(())
    }
}

/// The token of an `Authorization: Bearer` value, or
/// [`OidcError::MissingBearer`] when none was presented (M6-C53).
fn bearer_token(authorization: &str) -> Result<&str, OidcError> {
    authorization
        .strip_prefix("Bearer ")
        .or_else(|| authorization.strip_prefix("bearer "))
        .filter(|token| !token.is_empty())
        .ok_or(OidcError::MissingBearer)
}

/// One issuer and subject, in 16 bytes. One person who belongs to two tenants
/// is one caller, since only the catalog knows the tenant.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CallerKey([u8; 16]);

impl fmt::Debug for CallerKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("CallerKey")
    }
}

impl CallerKey {
    /// Build the bounded scheduler key from an already verified provider
    /// identity. The bytes remain opaque in diagnostics.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }
}

/// Only a verifier makes these.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ValidatedClaims {
    pub issuer: String,
    pub subject: String,
    pub scopes: BTreeSet<String>,
    pub expires_at: DateTime<Utc>,
}

pub use tunnel_authority_core::ValidatedAccessToken;

#[derive(Debug)]
pub enum OidcError {
    InvalidConfiguration,
    /// No `Authorization: Bearer` credential was presented at all: no header,
    /// another scheme, or an empty token (task row M6-C53).  Kept apart from
    /// [`OidcError::InvalidToken`] so a route never tells a consumer that
    /// sent a token that it sent none.
    MissingBearer,
    /// A token that is not a well-formed, correctly signed JWT for an approved
    /// key: undecodable, a bad signature, an oversized or malformed claim.
    InvalidToken,
    /// A correctly signed token whose registered claims this relay refuses:
    /// expired or not yet valid (`exp`/`nbf`, including expiry during the
    /// catalog lookup), or the wrong issuer, audience or subject (M6-C52's
    /// `iss`/`aud`/`exp` stage).
    ClaimsRejected,
    DisallowedAlgorithm,
    MissingKeyId,
    UnknownKey,
    InsufficientScope,
    UnknownConsumer,
    Catalog(CatalogError),
}

impl fmt::Display for OidcError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfiguration => {
                formatter.write_str("invalid OIDC verifier configuration")
            }
            Self::MissingBearer => formatter.write_str("no consumer bearer credential"),
            Self::InvalidToken => formatter.write_str("invalid consumer credential"),
            Self::ClaimsRejected => {
                formatter.write_str("consumer credential claims are not accepted")
            }
            Self::DisallowedAlgorithm => {
                formatter.write_str("consumer credential algorithm is not allowed")
            }
            Self::MissingKeyId => formatter.write_str("consumer credential has no key id"),
            Self::UnknownKey => formatter.write_str("consumer credential key is not approved"),
            Self::InsufficientScope => {
                formatter.write_str("consumer credential lacks required scope")
            }
            Self::UnknownConsumer => {
                formatter.write_str("consumer identity is not an active tenant member")
            }
            Self::Catalog(_) => formatter.write_str("consumer identity lookup failed"),
        }
    }
}

impl Error for OidcError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Catalog(error) => Some(error),
            _ => None,
        }
    }
}

#[derive(Debug, Deserialize)]
struct Claims {
    iss: String,
    sub: String,
    #[allow(dead_code)]
    aud: serde_json::Value,
    exp: usize,
    #[allow(dead_code)]
    #[serde(default)]
    nbf: Option<usize>,
    #[serde(default)]
    scope: Option<String>,
}

fn non_empty(value: String, _field: &'static str) -> Result<String, OidcError> {
    if value.trim().is_empty() {
        Err(OidcError::InvalidConfiguration)
    } else {
        Ok(value)
    }
}

/// Reject key material that does not belong to `algorithm`, so an approved
/// key can never be exercised by another algorithm family, and reject RSA
/// keys the verifier could not use.  jsonwebtoken checks the family again
/// when decoding; failing here turns a misconfigured key into a
/// configuration error instead of a silent per-request signature failure.
fn check_key_for_algorithm(key: &DecodingKey, algorithm: Algorithm) -> Result<(), OidcError> {
    match (algorithm, key.family(), key.kind()) {
        (Algorithm::RS256, AlgorithmFamily::Rsa, DecodingKeyKind::RsaModulusExponent { n, e }) => {
            check_rsa_public_key(n, e)
        }
        (Algorithm::RS256, AlgorithmFamily::Rsa, DecodingKeyKind::SecretOrDer(der)) => {
            let (modulus, exponent) = parse_pkcs1_rsa_public_key(der)?;
            check_rsa_public_key(modulus, exponent)
        }
        (Algorithm::EdDSA, AlgorithmFamily::Ed, DecodingKeyKind::SecretOrDer(raw))
            if raw.len() == ED25519_PUBLIC_KEY_LEN =>
        {
            Ok(())
        }
        _ => Err(OidcError::InvalidConfiguration),
    }
}

/// Accept only RSA public keys in the verifiable size range with an odd
/// public exponent of at least 3 (RFC 8017, section 3.1).
fn check_rsa_public_key(modulus: &[u8], exponent: &[u8]) -> Result<(), OidcError> {
    let is_odd = |value: &[u8]| value.last().is_some_and(|byte| byte & 1 == 1);
    let modulus_bits = unsigned_bit_length(modulus);
    let exponent_bits = unsigned_bit_length(exponent);
    if !(RSA_MIN_MODULUS_BITS..=RSA_MAX_MODULUS_BITS).contains(&modulus_bits)
        || !is_odd(modulus)
        || !(2..=RSA_MAX_PUBLIC_EXPONENT_BITS).contains(&exponent_bits)
        || !is_odd(exponent)
    {
        return Err(OidcError::InvalidConfiguration);
    }
    Ok(())
}

/// Bit length of a big-endian unsigned integer, ignoring leading zero bytes.
fn unsigned_bit_length(value: &[u8]) -> usize {
    let mut bytes = value;
    while let [0, rest @ ..] = bytes {
        bytes = rest;
    }
    bytes
        .first()
        .map_or(0, |first| bytes.len() * 8 - first.leading_zeros() as usize)
}

/// Extract `(modulus, exponent)` from a PKCS#1 `RSAPublicKey`
/// (`SEQUENCE { INTEGER n, INTEGER e }`), which is what jsonwebtoken yields
/// for both `RSA PUBLIC KEY` and SubjectPublicKeyInfo PEM inputs.  Anything
/// else, including an RSA private key, is rejected.
fn parse_pkcs1_rsa_public_key(der: &[u8]) -> Result<(&[u8], &[u8]), OidcError> {
    let (body, trailing) = read_der_element(der, 0x30)?;
    let (modulus, rest) = read_der_element(body, 0x02)?;
    let (exponent, rest) = read_der_element(rest, 0x02)?;
    if !trailing.is_empty() || !rest.is_empty() {
        return Err(OidcError::InvalidConfiguration);
    }
    Ok((
        der_positive_integer(modulus)?,
        der_positive_integer(exponent)?,
    ))
}

/// Split one DER element with the expected tag into `(contents, remainder)`,
/// accepting only minimal definite-length encodings.
fn read_der_element(input: &[u8], tag: u8) -> Result<(&[u8], &[u8]), OidcError> {
    let [actual, first, rest @ ..] = input else {
        return Err(OidcError::InvalidConfiguration);
    };
    if *actual != tag {
        return Err(OidcError::InvalidConfiguration);
    }
    let (length, rest) = if *first < 0x80 {
        (usize::from(*first), rest)
    } else {
        let count = usize::from(*first & 0x7f);
        if !(1..=4).contains(&count) || rest.len() < count {
            return Err(OidcError::InvalidConfiguration);
        }
        let (length_bytes, rest) = rest.split_at(count);
        let length = length_bytes
            .iter()
            .fold(0_usize, |acc, byte| (acc << 8) | usize::from(*byte));
        if length_bytes[0] == 0 || length < 0x80 {
            return Err(OidcError::InvalidConfiguration);
        }
        (length, rest)
    };
    if rest.len() < length {
        return Err(OidcError::InvalidConfiguration);
    }
    Ok(rest.split_at(length))
}

/// Contents of a DER INTEGER as an unsigned big-endian value.  Negative,
/// zero and non-minimal encodings are rejected.
fn der_positive_integer(contents: &[u8]) -> Result<&[u8], OidcError> {
    match contents {
        [first, ..] if *first & 0x80 != 0 => Err(OidcError::InvalidConfiguration),
        [0, rest @ ..] if rest.first().is_some_and(|byte| byte & 0x80 != 0) => Ok(rest),
        [] | [0, ..] => Err(OidcError::InvalidConfiguration),
        _ => Ok(contents),
    }
}

#[cfg(test)]
pub(crate) use tests::{service_verifier, timed_service_verifier};

#[cfg(test)]
mod tests {
    use super::{
        ApprovedJwk, DEFAULT_OIDC_LEEWAY_SECONDS, MAX_OIDC_LEEWAY_SECONDS, OidcConfig, OidcError,
        OidcVerifier,
    };
    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use chrono::Utc;
    use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, encode};
    use serde_json::{Value, json};
    use sha2::Digest as _;
    use std::{
        fs,
        path::PathBuf,
        process::Command,
        time::{Duration, SystemTime, UNIX_EPOCH},
    };

    const ISSUER: &str = "https://issuer.test";
    const AUDIENCE: &str = "agent-tunnel";
    const ED_KID: &str = "fixture-ed25519";
    const RSA_KID: &str = "fixture-rsa-2048";
    const RSA_EXPONENT: &str = "AQAB";

    /// Public half of a throwaway 2048-bit RSA key generated with OpenSSL for
    /// these tests.  The private half was discarded, so no token can be
    /// minted for it; it exercises RSA import rules and kid/algorithm binding.
    const RSA_2048_PUBLIC_PEM: &str = "-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAwpzxK4YhVbeIGQkBFuC8
Lwc5iX4NpKHeWN6c1zg6xBCJ2oDK+KD/Q19VR+/OeOcQvzeWHPnHM1c6Mg2vrBm+
6obc5R4gNQd+CZz9H4QS6SUQ+S2rjWVzCWpx0SWIzS4Uw7/yu/qHsoUWQVBVZIBQ
49AUBNLg6pCr+r6dwkxcr67+m5Jjw1+E9+Vq54tgGMzRocZWU79N75jXzLRzDOLb
OJex+CrCcek2owQ+Cv5f61+5gacszQjnu8kjt2Zsmnr0PVzNcaBwvbt66qJLAnXL
Zghu6JmWEGoeGYpG7XjX9S/A8n/9pA58xDnrsxSNnlRTy3LQMUtlDcDCd0jLvBLw
3wIDAQAB
-----END PUBLIC KEY-----
";
    /// JWK `n` of `RSA_2048_PUBLIC_PEM`.
    const RSA_2048_MODULUS: &str = "wpzxK4YhVbeIGQkBFuC8Lwc5iX4NpKHeWN6c1zg6xBCJ2oDK-KD_Q19VR-_OeOcQvzeWHPnHM1c6Mg2vrBm-6obc5R4gNQd-CZz9H4QS6SUQ-S2rjWVzCWpx0SWIzS4Uw7_yu_qHsoUWQVBVZIBQ49AUBNLg6pCr-r6dwkxcr67-m5Jjw1-E9-Vq54tgGMzRocZWU79N75jXzLRzDOLbOJex-CrCcek2owQ-Cv5f61-5gacszQjnu8kjt2Zsmnr0PVzNcaBwvbt66qJLAnXLZghu6JmWEGoeGYpG7XjX9S_A8n_9pA58xDnrsxSNnlRTy3LQMUtlDcDCd0jLvBLw3w";
    /// Public half of a throwaway 1024-bit RSA key: too small to approve.
    const RSA_1024_PUBLIC_PEM: &str = "-----BEGIN PUBLIC KEY-----
MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDRu53cgtApldqwowkHXRD5AlnU
71G7rc0hODdm3aimn3Arkj3zmhzrktgpMKYgo+QUY1JrsJnJNtRurIqhrPwTScZj
RmhmPwbfTUulxJsJXfAT1sT91WOq91SpqlIMjHOyIIUqiOwOcNqLVhCfEacwZ5Dz
JomFp0oAL1CkwVFrEQIDAQAB
-----END PUBLIC KEY-----
";
    /// JWK `n` of `RSA_1024_PUBLIC_PEM`.
    const RSA_1024_MODULUS: &str = "0bud3ILQKZXasKMJB10Q-QJZ1O9Ru63NITg3Zt2opp9wK5I985oc65LYKTCmIKPkFGNSa7CZyTbUbqyKoaz8E0nGY0ZoZj8G301LpcSbCV3wE9bE_dVjqvdUqapSDIxzsiCFKojsDnDai1YQnxGnMGeQ8yaJhadKAC9QpMFRaxE";
    /// An Ed25519 SubjectPublicKeyInfo PEM, which is not an RSA key.
    const ED25519_SPKI_PEM: &str = "-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEA+0dizco+FMBvifqw1ZUJzKYN5gspRlxsvm+MudOfijQ=
-----END PUBLIC KEY-----
";
    /// DER prefix of an Ed25519 SubjectPublicKeyInfo (RFC 8410).
    const ED25519_SPKI_PREFIX: [u8; 12] = [
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];

    /// A fresh Ed25519 signing key; nothing is persisted.
    struct EdKey {
        pkcs8: Vec<u8>,
        public: Vec<u8>,
    }

    impl EdKey {
        fn generate() -> Self {
            let rng = aws_lc_rs::rand::SystemRandom::new();
            let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("generate Ed25519 key");
            let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("parse Ed25519 key");
            Self {
                pkcs8: pkcs8.as_ref().to_vec(),
                public: pair.public_key().as_ref().to_vec(),
            }
        }

        fn approved(&self, kid: &str) -> ApprovedJwk {
            ApprovedJwk::from_ed25519_der(kid, &self.public).expect("approved Ed25519 key")
        }

        fn sign(&self, header: &Header, claims: &Value) -> String {
            encode(header, claims, &EncodingKey::from_ed_der(&self.pkcs8)).expect("sign token")
        }
    }

    /// Generate a disposable RSA issuer key without storing private material
    /// in the repository.  Refreshable mode is deliberately RS256-only, so
    /// these tests exercise the same algorithm and key parser as production.
    struct RsaFixture {
        directory: PathBuf,
        private_pem: Vec<u8>,
        public_pem: Vec<u8>,
    }

    impl RsaFixture {
        fn generate() -> Self {
            let directory =
                std::env::temp_dir().join(format!("tunnel-catalog-oidc-{}", uuid::Uuid::new_v4()));
            fs::create_dir(&directory).expect("create OIDC fixture directory");
            let private_path = directory.join("issuer-key.pem");
            let public_path = directory.join("issuer-public.pem");
            let private = private_path.to_str().expect("private fixture path");
            let public = public_path.to_str().expect("public fixture path");
            let generated = Command::new("openssl")
                .args([
                    "genpkey",
                    "-algorithm",
                    "RSA",
                    "-pkeyopt",
                    "rsa_keygen_bits:2048",
                    "-out",
                    private,
                ])
                .output()
                .expect("openssl is available for the RSA fixture");
            assert!(
                generated.status.success(),
                "openssl RSA fixture generation failed"
            );
            let published = Command::new("openssl")
                .args(["pkey", "-in", private, "-pubout", "-out", public])
                .output()
                .expect("openssl public-key export");
            assert!(
                published.status.success(),
                "openssl RSA public-key export failed"
            );
            Self {
                directory,
                private_pem: fs::read(private_path).expect("read fixture private key"),
                public_pem: fs::read(public_path).expect("read fixture public key"),
            }
        }

        fn approved(&self, kid: &str) -> ApprovedJwk {
            ApprovedJwk::from_rsa_pem(kid, &self.public_pem).expect("approved RSA fixture key")
        }

        fn sign(&self, kid: &str, claims: &Value) -> String {
            let mut header = Header::new(Algorithm::RS256);
            header.kid = Some(kid.to_owned());
            encode(
                &header,
                claims,
                &EncodingKey::from_rsa_pem(&self.private_pem).expect("fixture private key"),
            )
            .expect("sign RSA fixture token")
        }
    }

    impl Drop for RsaFixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.directory);
        }
    }

    fn now() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock after epoch")
            .as_secs()
    }

    fn claims() -> Value {
        json!({
            "iss": ISSUER,
            "aud": AUDIENCE,
            "sub": "consumer-a",
            "exp": now() + 300,
            "iat": now(),
            "scope": "echo:invoke devices:read",
        })
    }

    fn header(algorithm: Algorithm, kid: &str) -> Header {
        let mut header = Header::new(algorithm);
        header.kid = Some(kid.to_owned());
        header
    }

    fn config(keys: Vec<ApprovedJwk>) -> OidcConfig {
        OidcConfig::new(ISSUER, [AUDIENCE.to_owned()], keys).expect("OIDC config")
    }

    fn verifier(keys: Vec<ApprovedJwk>) -> OidcVerifier {
        OidcVerifier::new(config(keys)).expect("OIDC verifier")
    }

    fn rsa_key() -> ApprovedJwk {
        ApprovedJwk::from_rsa_pem(RSA_KID, RSA_2048_PUBLIC_PEM.as_bytes())
            .expect("approved RSA key")
    }

    fn encode_part(value: &Value) -> String {
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(value).expect("JSON part"))
    }

    /// Replace a signed token's header, keeping its payload and signature.
    fn relabel(token: &str, header: &Value) -> String {
        let mut parts = token.split('.');
        let _ = parts.next();
        let payload = parts.next().expect("payload");
        let signature = parts.next().expect("signature");
        format!("{}.{payload}.{signature}", encode_part(header))
    }

    /// Replace a signed token's payload, keeping its header and signature.
    fn replace_payload(token: &str, claims: &Value) -> String {
        let mut parts = token.split('.');
        let header = parts.next().expect("header");
        let _ = parts.next();
        let signature = parts.next().expect("signature");
        format!("{header}.{}.{signature}", encode_part(claims))
    }

    fn rejects(result: Result<impl std::fmt::Debug, OidcError>, check: fn(&OidcError) -> bool) {
        match result {
            Err(error) if check(&error) => {}
            other => panic!("unexpected outcome: {other:?}"),
        }
    }

    fn invalid_token(error: &OidcError) -> bool {
        matches!(error, OidcError::InvalidToken)
    }

    /// M6-C52/M6-C53: a correctly signed token whose `iss`, `aud`, `sub`,
    /// `exp` or `nbf` is refused is its own stage, not "invalid token".
    fn claims_rejected(error: &OidcError) -> bool {
        matches!(error, OidcError::ClaimsRejected)
    }

    /// M6-C53: no bearer credential at all is not an invalid one.
    fn missing_bearer(error: &OidcError) -> bool {
        matches!(error, OidcError::MissingBearer)
    }

    fn invalid_configuration(error: &OidcError) -> bool {
        matches!(error, OidcError::InvalidConfiguration)
    }

    fn disallowed_algorithm(error: &OidcError) -> bool {
        matches!(error, OidcError::DisallowedAlgorithm)
    }

    fn unknown_key(error: &OidcError) -> bool {
        matches!(error, OidcError::UnknownKey)
    }

    #[test]
    fn accepts_eddsa_token_with_approved_kid_and_required_claims() {
        let key = EdKey::generate();
        let verifier = verifier(vec![key.approved(ED_KID)]);
        let token = key.sign(&header(Algorithm::EdDSA, ED_KID), &claims());
        let validated = verifier
            .validate_bearer(&format!("Bearer {token}"))
            .expect("approved token validates");
        assert_eq!(validated.issuer, ISSUER);
        assert_eq!(validated.subject, "consumer-a");
        assert!(validated.scopes.contains("echo:invoke"));
        assert!(validated.scopes.contains("devices:read"));
        assert!(validated.expires_at > Utc::now());
        let lower_case_scheme = verifier
            .validate_bearer(&format!("bearer {token}"))
            .expect("lower-case scheme validates");
        assert_eq!(lower_case_scheme, validated);
    }

    #[test]
    fn rejects_header_algorithms_outside_rs256_and_eddsa() {
        let key = EdKey::generate();
        let verifier = verifier(vec![key.approved(ED_KID), rsa_key()]);
        let signed = key.sign(&header(Algorithm::EdDSA, ED_KID), &claims());
        for algorithm in [
            "HS256", "HS384", "HS512", "RS384", "RS512", "PS256", "ES256",
        ] {
            for kid in [ED_KID, RSA_KID] {
                let token = relabel(&signed, &json!({ "alg": algorithm, "kid": kid }));
                rejects(verifier.validate_token(&token), disallowed_algorithm);
            }
        }
        // `none` and a missing `alg` are not even parseable headers.
        let token = relabel(&signed, &json!({ "alg": "none", "kid": ED_KID }));
        rejects(verifier.validate_token(&token), invalid_token);
        let token = relabel(&signed, &json!({ "kid": ED_KID }));
        rejects(verifier.validate_token(&token), invalid_token);
        // jsonwebtoken 10 parses unknown header members as strings, so a
        // non-string member fails closed as well.
        let token = relabel(
            &signed,
            &json!({ "alg": "EdDSA", "kid": ED_KID, "b64": false }),
        );
        rejects(verifier.validate_token(&token), invalid_token);
    }

    #[test]
    fn rejects_missing_and_unknown_key_ids() {
        let key = EdKey::generate();
        let verifier = verifier(vec![key.approved(ED_KID)]);
        let no_kid = key.sign(&Header::new(Algorithm::EdDSA), &claims());
        rejects(verifier.validate_token(&no_kid), |error| {
            matches!(error, OidcError::MissingKeyId)
        });
        let unknown = key.sign(&header(Algorithm::EdDSA, "rotated-away"), &claims());
        rejects(verifier.validate_token(&unknown), unknown_key);
    }

    #[test]
    fn binds_each_kid_to_its_key_type_and_algorithm() {
        let key = EdKey::generate();
        let verifier = verifier(vec![key.approved(ED_KID), rsa_key()]);
        let signed = key.sign(&header(Algorithm::EdDSA, ED_KID), &claims());
        // An EdDSA signature cannot be presented under the RSA key's kid ...
        let cross_kid = relabel(&signed, &json!({ "alg": "EdDSA", "kid": RSA_KID }));
        rejects(verifier.validate_token(&cross_kid), unknown_key);
        // ... nor re-labelled as RS256 to reach the Ed25519 key ...
        let cross_alg = relabel(&signed, &json!({ "alg": "RS256", "kid": ED_KID }));
        rejects(verifier.validate_token(&cross_alg), unknown_key);
        // ... and re-labelled as RS256 for the RSA kid it fails signature
        // verification against the RSA key without panicking.
        let confused = relabel(&signed, &json!({ "alg": "RS256", "kid": RSA_KID }));
        rejects(verifier.validate_token(&confused), invalid_token);
    }

    #[test]
    fn rejects_unapproved_signers_and_tampered_payloads() {
        let approved = EdKey::generate();
        let rogue = EdKey::generate();
        let verifier = verifier(vec![approved.approved(ED_KID)]);
        let rogue_token = rogue.sign(&header(Algorithm::EdDSA, ED_KID), &claims());
        rejects(verifier.validate_token(&rogue_token), invalid_token);
        let genuine = approved.sign(&header(Algorithm::EdDSA, ED_KID), &claims());
        let mut tampered = claims();
        tampered["sub"] = json!("consumer-b");
        rejects(
            verifier.validate_token(&replace_payload(&genuine, &tampered)),
            invalid_token,
        );
        let unsigned = format!(
            "{}.{}.",
            encode_part(&json!({ "alg": "EdDSA", "kid": ED_KID })),
            encode_part(&claims())
        );
        rejects(verifier.validate_token(&unsigned), invalid_token);
        rejects(verifier.validate_token("not.a-jwt"), invalid_token);
        rejects(verifier.validate_token(""), invalid_token);
    }

    #[test]
    fn requires_exp_iss_sub_and_aud_claims() {
        let key = EdKey::generate();
        let verifier = verifier(vec![key.approved(ED_KID)]);
        for claim in ["exp", "iss", "sub", "aud"] {
            let mut claims = claims();
            claims.as_object_mut().expect("claims object").remove(claim);
            let token = key.sign(&header(Algorithm::EdDSA, ED_KID), &claims);
            rejects(verifier.validate_token(&token), invalid_token);
        }
    }

    #[test]
    fn rejects_wrong_issuer_wrong_audience_and_blank_subject() {
        let key = EdKey::generate();
        let verifier = verifier(vec![key.approved(ED_KID)]);
        let sign = |claims: &Value| key.sign(&header(Algorithm::EdDSA, ED_KID), claims);
        let mut wrong_issuer = claims();
        wrong_issuer["iss"] = json!("https://other-issuer.test");
        rejects(
            verifier.validate_token(&sign(&wrong_issuer)),
            claims_rejected,
        );
        let mut wrong_audience = claims();
        wrong_audience["aud"] = json!("agent-tunnel-staging");
        rejects(
            verifier.validate_token(&sign(&wrong_audience)),
            claims_rejected,
        );
        let mut foreign_audiences = claims();
        foreign_audiences["aud"] = json!(["someone-else", "another-service"]);
        rejects(
            verifier.validate_token(&sign(&foreign_audiences)),
            claims_rejected,
        );
        let mut empty_audiences = claims();
        empty_audiences["aud"] = json!([]);
        rejects(
            verifier.validate_token(&sign(&empty_audiences)),
            claims_rejected,
        );
        // RFC 7519 allows several audiences as long as this relay is one.
        let mut shared_audience = claims();
        shared_audience["aud"] = json!(["someone-else", AUDIENCE]);
        verifier
            .validate_token(&sign(&shared_audience))
            .expect("audience list containing this relay validates");
        let mut blank_subject = claims();
        blank_subject["sub"] = json!("   ");
        rejects(
            verifier.validate_token(&sign(&blank_subject)),
            claims_rejected,
        );
        let mut numeric_subject = claims();
        numeric_subject["sub"] = json!(42);
        rejects(
            verifier.validate_token(&sign(&numeric_subject)),
            invalid_token,
        );
    }

    /// M7-C174: the default leeway is sixty seconds and applies to `nbf`
    /// only (an issuer clock ahead of the relay's); `exp` is strict; the cap
    /// is sixty seconds; a verifier configured with zero leeway is exact.
    #[test]
    fn enforces_exp_and_nbf_with_only_the_configured_leeway() {
        let key = EdKey::generate();
        let default = verifier(vec![key.approved(ED_KID)]);
        assert_eq!(default.config().leeway_seconds, DEFAULT_OIDC_LEEWAY_SECONDS);
        assert_eq!(DEFAULT_OIDC_LEEWAY_SECONDS, 60);
        let sign = |claims: &Value| key.sign(&header(Algorithm::EdDSA, ED_KID), claims);
        // `nbf` 50 s ahead: inside the leeway, accepted.
        let mut ahead_inside = claims();
        ahead_inside["nbf"] = json!(now() + 50);
        default
            .validate_token(&sign(&ahead_inside))
            .expect("an nbf 50 s ahead is inside the leeway");
        // `nbf` 70 s ahead: beyond the leeway, refused.
        let mut ahead_beyond = claims();
        ahead_beyond["nbf"] = json!(now() + 70);
        rejects(
            default.validate_token(&sign(&ahead_beyond)),
            claims_rejected,
        );
        // `exp` 1 s past: refused, no leeway on expiry.
        let mut just_expired = claims();
        just_expired["exp"] = json!(now() - 1);
        rejects(
            default.validate_token(&sign(&just_expired)),
            claims_rejected,
        );
        let mut already_valid = claims();
        already_valid["nbf"] = json!(now() - 5);
        default
            .validate_token(&sign(&already_valid))
            .expect("past nbf validates");
        // A verifier configured with zero leeway is exact on `nbf` too.
        let strict = OidcVerifier::new(config(vec![key.approved(ED_KID)]).with_leeway_seconds(0))
            .expect("zero leeway is allowed");
        rejects(strict.validate_token(&sign(&ahead_inside)), claims_rejected);
        // The cap is sixty seconds.
        OidcVerifier::new(
            config(vec![key.approved(ED_KID)]).with_leeway_seconds(MAX_OIDC_LEEWAY_SECONDS),
        )
        .expect("a sixty second leeway is allowed");
        assert_eq!(MAX_OIDC_LEEWAY_SECONDS, 60);
        rejects(
            OidcVerifier::new(
                config(vec![key.approved(ED_KID)]).with_leeway_seconds(MAX_OIDC_LEEWAY_SECONDS + 1),
            ),
            invalid_configuration,
        );
    }

    #[test]
    fn rejects_malformed_exp_and_nbf_types() {
        // CVE-2026-25537 / GHSA-h395-gr6q-cpjc: jsonwebtoken < 10.3.0 treated
        // a claim that failed to parse like an absent one when it was
        // validated but not required.  `nbf` is validated-but-optional here,
        // which is the exact shape of the advisory; every malformed value
        // must still fail closed.
        let key = EdKey::generate();
        let verifier = verifier(vec![key.approved(ED_KID)]);
        // An explicit JSON null is malformed too: jsonwebtoken 10.3.0 reports
        // it as an invalid claim format rather than skipping the check.
        let cases = [
            ("nbf", json!("99999999999")),
            ("nbf", json!(-1)),
            ("nbf", json!(1.5)),
            ("nbf", json!([1])),
            ("nbf", json!({ "at": 1 })),
            ("nbf", json!(null)),
            ("exp", json!("never")),
            ("exp", json!(-1)),
            ("exp", json!(1e30)),
            ("exp", json!(null)),
        ];
        for (claim, value) in cases {
            let mut claims = claims();
            claims[claim] = value.clone();
            let token = key.sign(&header(Algorithm::EdDSA, ED_KID), &claims);
            match verifier.validate_token(&token) {
                Err(OidcError::InvalidToken) => {}
                other => panic!("{claim}={value} was not rejected: {other:?}"),
            }
        }
        // An absent `nbf` remains optional.
        let claims = claims();
        assert!(claims.get("nbf").is_none());
        verifier
            .validate_token(&key.sign(&header(Algorithm::EdDSA, ED_KID), &claims))
            .expect("token without nbf validates");
    }

    pub(crate) fn service_verifier() -> (OidcVerifier, impl Fn(&str) -> String) {
        let (verifier, issue) = timed_service_verifier();
        (verifier, move |scope| issue(scope, now() + 300))
    }

    pub(crate) fn timed_service_verifier() -> (OidcVerifier, impl Fn(&str, u64) -> String) {
        let key = EdKey::generate();
        let config = config(vec![key.approved(ED_KID)])
            .with_required_scopes(["devices:read".to_owned()])
            .unwrap();
        let token = move |scope: &str, expiry: u64| {
            let mut c = claims();
            c["exp"] = json!(expiry);
            c["iat"] = json!(expiry.saturating_sub(300));
            c["scope"] = json!(scope);
            format!("Bearer {}", key.sign(&header(Algorithm::EdDSA, ED_KID), &c))
        };
        (OidcVerifier::new(config).unwrap(), token)
    }

    #[test]
    fn service_token_must_still_be_live_after_the_read() {
        let (verifier, token) = service_verifier();
        let claims = verifier
            .validate_bearer(&token("devices:read echo:invoke"))
            .unwrap();
        let expiry = claims.expires_at;
        let consumer = crate::AuthenticatedConsumer {
            tenant_id: uuid::Uuid::new_v4(),
            principal_id: uuid::Uuid::new_v4(),
        };
        assert!(
            claims
                .clone()
                .bind_consumer(
                    consumer.clone(),
                    true,
                    expiry - chrono::Duration::microseconds(1)
                )
                .is_ok()
        );
        for completed in [expiry, expiry + chrono::Duration::seconds(1)] {
            for scoped in [true, false] {
                assert!(matches!(
                    claims
                        .clone()
                        .bind_consumer(consumer.clone(), scoped, completed),
                    Err(OidcError::ClaimsRejected)
                ));
            }
        }
    }

    #[tokio::test]
    async fn service_selection_preserves_unknown_consumer_and_scope_ordering() {
        use crate::{
            Catalog, CatalogFixture, MembershipRecord, MembershipRole, MemoryCatalog,
            PrincipalIdentity, ServiceOwnerQuery, TenantRecord, UserRecord,
        };
        use uuid::Uuid;
        let catalog = MemoryCatalog::new();
        let (verifier, token) = service_verifier();
        let caps = [json!({"operations":["echo:invoke"]})];
        let query = crate::ServiceQuery::Group(ServiceOwnerQuery {
            group_id: None,
            service_id: Uuid::new_v4(),
            service_type: "echo",
            operation: "echo:invoke",
            capabilities: &caps,
        });
        let check = async |scope: &str| {
            verifier
                .authenticate_for_service(&catalog, &token(scope), None, query)
                .await
        };
        assert!(matches!(check("").await, Err(OidcError::UnknownConsumer)));
        let user_id = Uuid::new_v4();
        let tenant_id = Uuid::new_v4();
        catalog
            .seed_fixture(&CatalogFixture {
                tenants: vec![TenantRecord {
                    tenant_id,
                    display_name: "test".into(),
                    active: true,
                }],
                users: vec![UserRecord {
                    user_id,
                    display_name: "test".into(),
                }],
                identities: vec![PrincipalIdentity {
                    issuer: ISSUER.into(),
                    subject: "consumer-a".into(),
                    user_id,
                }],
                memberships: vec![MembershipRecord {
                    tenant_id,
                    user_id,
                    role: MembershipRole::Member,
                    active: true,
                }],
                ..CatalogFixture::default()
            })
            .await
            .unwrap();
        for scopes in ["", "echo:invoke", "devices:read"] {
            assert!(matches!(
                check(scopes).await,
                Err(OidcError::InsufficientScope)
            ));
        }
        let (verified, prefetched) = check("echo:invoke devices:read").await.unwrap();
        assert!(prefetched.is_none());
        assert_eq!(verified.consumer.principal_id, user_id);
        assert_eq!(verified.consumer.tenant_id, tenant_id);
        assert!(matches!(
            verifier
                .authenticate_for_service(
                    &catalog,
                    &token("devices:read echo:invoke"),
                    Some(Uuid::new_v4()),
                    query
                )
                .await,
            Err(OidcError::UnknownConsumer)
        ));
    }

    #[test]
    fn enforces_required_scopes_and_bearer_framing() {
        let key = EdKey::generate();
        let config = config(vec![key.approved(ED_KID)])
            .with_required_scopes(["echo:invoke".to_owned()])
            .expect("required scope");
        let verifier = OidcVerifier::new(config).expect("OIDC verifier");
        let token = key.sign(&header(Algorithm::EdDSA, ED_KID), &claims());
        verifier
            .validate_bearer(&format!("Bearer {token}"))
            .expect("scoped token validates");
        rejects(verifier.validate_bearer(&token), missing_bearer);
        rejects(
            verifier.validate_bearer(&format!("Basic {token}")),
            missing_bearer,
        );
        rejects(verifier.validate_bearer("Bearer "), missing_bearer);
        rejects(verifier.validate_bearer(""), missing_bearer);
        let oversized = format!("Bearer {token}{}", "A".repeat(32 * 1024));
        rejects(verifier.validate_bearer(&oversized), invalid_token);
        let mut other_scope = claims();
        other_scope["scope"] = json!("devices:read");
        rejects(
            verifier.validate_token(&key.sign(&header(Algorithm::EdDSA, ED_KID), &other_scope)),
            |error| matches!(error, OidcError::InsufficientScope),
        );
        let mut no_scope = claims();
        no_scope
            .as_object_mut()
            .expect("claims object")
            .remove("scope");
        rejects(
            verifier.validate_token(&key.sign(&header(Algorithm::EdDSA, ED_KID), &no_scope)),
            |error| matches!(error, OidcError::InsufficientScope),
        );
    }

    #[test]
    fn ed25519_keys_must_be_exactly_32_raw_bytes() {
        let key = EdKey::generate();
        assert!(ApprovedJwk::from_ed25519_der(ED_KID, &key.public).is_ok());
        // Relay tests use an all-zero placeholder when no token is validated.
        assert!(ApprovedJwk::from_ed25519_der(ED_KID, &[0_u8; 32]).is_ok());
        rejects(
            ApprovedJwk::from_ed25519_der(ED_KID, &[]),
            invalid_configuration,
        );
        rejects(
            ApprovedJwk::from_ed25519_der(ED_KID, &key.public[..31]),
            invalid_configuration,
        );
        let mut too_long = key.public.clone();
        too_long.push(0);
        rejects(
            ApprovedJwk::from_ed25519_der(ED_KID, &too_long),
            invalid_configuration,
        );
        // A SubjectPublicKeyInfo encoding is refused rather than truncated.
        let spki: Vec<u8> = ED25519_SPKI_PREFIX
            .iter()
            .chain(key.public.iter())
            .copied()
            .collect();
        rejects(
            ApprovedJwk::from_ed25519_der(ED_KID, &spki),
            invalid_configuration,
        );
        rejects(
            ApprovedJwk::from_ed25519_der(" ", &key.public),
            invalid_configuration,
        );
    }

    #[test]
    fn rsa_keys_must_be_2048_to_4096_bit_public_keys() {
        assert!(ApprovedJwk::from_rsa_pem(RSA_KID, RSA_2048_PUBLIC_PEM.as_bytes()).is_ok());
        rejects(
            ApprovedJwk::from_rsa_pem(RSA_KID, RSA_1024_PUBLIC_PEM.as_bytes()),
            invalid_configuration,
        );
        rejects(
            ApprovedJwk::from_rsa_pem(RSA_KID, ED25519_SPKI_PEM.as_bytes()),
            invalid_configuration,
        );
        rejects(
            ApprovedJwk::from_rsa_pem(RSA_KID, b"not a pem"),
            invalid_configuration,
        );
        rejects(
            ApprovedJwk::from_rsa_pem("", RSA_2048_PUBLIC_PEM.as_bytes()),
            invalid_configuration,
        );
        // JWK components follow the same rules.
        let components = |n: &str, e: &str| {
            DecodingKey::from_rsa_components(n, e).expect("base64url components")
        };
        assert!(
            ApprovedJwk::from_decoding_key(
                RSA_KID,
                Algorithm::RS256,
                components(RSA_2048_MODULUS, RSA_EXPONENT)
            )
            .is_ok()
        );
        assert!(
            ApprovedJwk::from_decoding_key(
                RSA_KID,
                Algorithm::RS256,
                components(RSA_2048_MODULUS, "Aw")
            )
            .is_ok(),
            "e = 3 is the smallest legal exponent"
        );
        for (name, n, e) in [
            ("1024-bit modulus", RSA_1024_MODULUS, RSA_EXPONENT),
            ("even exponent", RSA_2048_MODULUS, "AQAC"),
            ("exponent of one", RSA_2048_MODULUS, "AQ"),
            ("exponent of zero", RSA_2048_MODULUS, "AA"),
            ("exponent above 2^33", RSA_2048_MODULUS, "AgAAAAE"),
            ("empty exponent", RSA_2048_MODULUS, ""),
        ] {
            match ApprovedJwk::from_decoding_key(RSA_KID, Algorithm::RS256, components(n, e)) {
                Err(OidcError::InvalidConfiguration) => {}
                other => panic!("{name} was not rejected: {other:?}"),
            }
        }
        // Size boundaries, using raw components.
        let modulus = |bytes: usize| {
            let mut modulus = vec![0xff_u8; bytes];
            modulus[0] = 0x80;
            modulus
        };
        let exponent = [0x01, 0x00, 0x01];
        for (name, bytes, accepted) in [
            ("2040-bit", 255, false),
            ("2048-bit", 256, true),
            ("4096-bit", 512, true),
            ("4104-bit", 513, false),
        ] {
            let key = DecodingKey::from_rsa_raw_components(&modulus(bytes), &exponent);
            let result = ApprovedJwk::from_decoding_key(RSA_KID, Algorithm::RS256, key);
            assert_eq!(result.is_ok(), accepted, "{name}: {result:?}");
        }
        let mut even_modulus = modulus(256);
        even_modulus[255] = 0xfe;
        rejects(
            ApprovedJwk::from_decoding_key(
                RSA_KID,
                Algorithm::RS256,
                DecodingKey::from_rsa_raw_components(&even_modulus, &exponent),
            ),
            invalid_configuration,
        );
    }

    #[test]
    fn decoding_keys_must_match_the_approved_algorithm_family() {
        let key = EdKey::generate();
        let ed25519 = DecodingKey::from_ed_der(&key.public);
        assert!(ApprovedJwk::from_decoding_key(ED_KID, Algorithm::EdDSA, ed25519.clone()).is_ok());
        rejects(
            ApprovedJwk::from_decoding_key(ED_KID, Algorithm::RS256, ed25519),
            invalid_configuration,
        );
        let rsa = DecodingKey::from_rsa_components(RSA_2048_MODULUS, RSA_EXPONENT)
            .expect("RSA components");
        rejects(
            ApprovedJwk::from_decoding_key(RSA_KID, Algorithm::EdDSA, rsa.clone()),
            invalid_configuration,
        );
        // An HMAC secret is never a verification key, whatever it is labelled.
        let secret = DecodingKey::from_secret(b"shared-secret").expect("nonempty HMAC key");
        rejects(
            ApprovedJwk::from_decoding_key("hmac", Algorithm::RS256, secret.clone()),
            invalid_configuration,
        );
        rejects(
            ApprovedJwk::from_decoding_key("hmac", Algorithm::EdDSA, secret.clone()),
            invalid_configuration,
        );
        rejects(
            ApprovedJwk::from_decoding_key("hmac", Algorithm::HS256, secret),
            disallowed_algorithm,
        );
        for algorithm in [
            Algorithm::RS384,
            Algorithm::RS512,
            Algorithm::PS256,
            Algorithm::ES256,
        ] {
            rejects(
                ApprovedJwk::from_decoding_key(RSA_KID, algorithm, rsa.clone()),
                disallowed_algorithm,
            );
        }
    }

    #[test]
    fn verifier_configuration_rejects_empty_sets_and_duplicate_kids() {
        let key = EdKey::generate();
        rejects(
            OidcConfig::new(ISSUER, [AUDIENCE.to_owned()], Vec::new()),
            invalid_configuration,
        );
        rejects(
            OidcConfig::new(
                ISSUER,
                [AUDIENCE.to_owned()],
                vec![key.approved(ED_KID), key.approved(ED_KID)],
            ),
            invalid_configuration,
        );
        rejects(
            OidcConfig::new(" ", [AUDIENCE.to_owned()], vec![key.approved(ED_KID)]),
            invalid_configuration,
        );
        rejects(
            OidcConfig::new(ISSUER, [" ".to_owned()], vec![key.approved(ED_KID)]),
            invalid_configuration,
        );
        rejects(
            OidcConfig::new(ISSUER, Vec::new(), vec![key.approved(ED_KID)])
                .and_then(OidcVerifier::new),
            invalid_configuration,
        );
    }

    #[test]
    fn a_remembered_token_still_meets_expiry_and_its_exact_verifier_and_keys() {
        let remembered = |verifier: &OidcVerifier, token: &str| {
            let digest: [u8; 32] = super::Sha256::digest(token.as_bytes()).into();
            let snapshot = verifier.current_key_snapshot().expect("fresh keys");
            super::VerifiedToken::find(&digest, &snapshot).is_some()
        };
        let key = EdKey::generate();
        let mut header = Header::new(Algorithm::EdDSA);
        header.kid = Some(ED_KID.to_owned());
        let verifier = OidcVerifier::new(config(vec![key.approved(ED_KID)])).expect("verifier");

        let mut short = claims();
        short["exp"] = json!(Utc::now().timestamp() + 2);
        let short = key.sign(&header, &short);
        let first = verifier.validate_token(&short).expect("still valid");
        assert!(remembered(&verifier, &short));
        assert_eq!(verifier.validate_token(&short).expect("reused"), first);
        std::thread::sleep(Duration::from_millis(2_100));
        assert!(
            remembered(&verifier, &short),
            "the entry outlives the token"
        );
        rejects(verifier.validate_token(&short), claims_rejected);

        // Neither another key under the same ID nor another audience can
        // reuse this verifier's answer, even on the same thread.
        let token = key.sign(&header, &claims());
        verifier.validate_token(&token).expect("valid");
        let replaced = OidcVerifier::new(config(vec![EdKey::generate().approved(ED_KID)]))
            .expect("replacement key");
        rejects(replaced.validate_token(&token), invalid_token);
        let elsewhere = OidcConfig::new(
            ISSUER,
            ["another-audience".to_owned()],
            vec![key.approved(ED_KID)],
        )
        .expect("other audience");
        let elsewhere = OidcVerifier::new(elsewhere).expect("other verifier");
        rejects(elsewhere.validate_token(&token), claims_rejected);
        assert!(!remembered(&replaced, &token) && !remembered(&elsewhere, &token));
        // Many scopes cost far more memory than their token.
        let mut many = claims();
        many["scope"] = json!(
            (0..=64)
                .map(|n| format!("s{n}"))
                .collect::<Vec<_>>()
                .join(" ")
        );
        let many = key.sign(&header, &many);
        assert_eq!(
            verifier.validate_token(&many).expect("valid").scopes.len(),
            65
        );
        assert!(!remembered(&verifier, &many));
        // A changed signature is a different token.
        let mut forged = token.clone().into_bytes();
        let middle = forged.len() - 20;
        forged[middle] = if forged[middle] == b'A' { b'B' } else { b'A' };
        let forged = String::from_utf8(forged).expect("ASCII token");
        rejects(verifier.validate_token(&forged), invalid_token);
        assert!(!remembered(&verifier, &forged));
    }

    #[test]
    fn verified_table_grows_only_for_new_slots_and_replaces_collisions_in_place() {
        let key = EdKey::generate();
        let verifier = OidcVerifier::new(config(vec![key.approved(ED_KID)])).expect("verifier");
        let snapshot = verifier.current_key_snapshot().expect("fresh keys");
        let token = |first: u8| super::VerifiedToken {
            digest: [first; 32],
            snapshot: snapshot.clone(),
            verified_at: Utc::now(),
            claims: super::ValidatedClaims {
                issuer: ISSUER.to_owned(),
                subject: first.to_string(),
                scopes: std::collections::BTreeSet::new(),
                expires_at: Utc::now() + chrono::Duration::seconds(60),
            },
        };
        let mut table = super::VerifiedTable::new();
        assert_eq!(table.entries.capacity(), 0);
        // The highest numbered slot may be the only one this worker needs.
        table.insert(token(127));
        assert_eq!(table.entries.capacity(), 1);
        assert!(table.get(0).is_none());
        for first in (0..=255_u8).rev() {
            table.insert(token(first));
        }
        assert_eq!(table.entries.len(), super::VERIFIED_SLOTS);
        for slot in 0..super::VERIFIED_SLOTS {
            let entry = table.get(slot).expect("occupied");
            assert_eq!(entry.digest, [slot as u8; 32]);
            assert_eq!(entry.claims.subject, slot.to_string());
        }
    }

    /// Tokens share a slot, and one that differs from the remembered one in a
    /// single bit of its digest, wherever that is, never gets its claims.
    #[test]
    fn a_remembered_token_is_found_by_its_whole_digest() {
        let key = EdKey::generate();
        let verifier = OidcVerifier::new(config(vec![key.approved(ED_KID)])).expect("verifier");
        let snapshot = verifier.current_key_snapshot().expect("fresh keys");
        let digest: [u8; 32] = super::Sha256::digest(b"a token").into();
        let claims = super::ValidatedClaims {
            issuer: ISSUER.to_owned(),
            subject: "the remembered one".to_owned(),
            scopes: std::collections::BTreeSet::new(),
            expires_at: Utc::now() + chrono::Duration::seconds(60),
        };
        super::VerifiedToken {
            digest,
            snapshot: snapshot.clone(),
            verified_at: Utc::now(),
            claims: claims.clone(),
        }
        .remember();
        for byte in 0..digest.len() {
            let mut other = digest;
            // The highest bit does not choose the slot.
            other[byte] ^= 0x80;
            assert_eq!(super::verified_slot(&other), super::verified_slot(&digest));
            let found = super::VerifiedToken::find(&other, &snapshot);
            assert!(found.is_none(), "byte {byte} is not compared");
        }
        let found = super::VerifiedToken::find(&digest, &snapshot);
        assert!(found.is_some_and(|found| found == claims));
    }

    #[tokio::test(start_paused = true)]
    async fn refreshable_rsa_snapshot_replaces_as_one_set_and_expires_absolutely() {
        // Snapshot freshness uses Tokio's monotonic clock. Exercise the exact
        // deadline even when RSA signing or a busy runner takes longer than it.
        let lifetime = Duration::from_millis(160);
        let fixture = RsaFixture::generate();
        let config = config(vec![fixture.approved("old-kid")]);
        let (verifier, publisher) =
            OidcVerifier::new_refreshable(config, lifetime).expect("refreshable RSA verifier");
        let old_token = fixture.sign("old-kid", &claims());
        verifier
            .validate_token(&old_token)
            .expect("bootstrap RSA key validates");

        let unknown_before_refresh = fixture.sign("new-kid", &claims());
        rejects(
            verifier.validate_token(&unknown_before_refresh),
            unknown_key,
        );

        tokio::time::advance(lifetime / 2).await;
        let ed25519 = EdKey::generate();
        rejects(
            publisher.replace(vec![ed25519.approved("not-rsa")]),
            disallowed_algorithm,
        );
        verifier
            .validate_token(&old_token)
            .expect("invalid update leaves the old snapshot unchanged");

        // The failed update did not extend the bootstrap snapshot's original
        // deadline.  A valid refresh below is the only operation that resets
        // freshness.
        tokio::time::advance(lifetime / 2).await;
        rejects(verifier.validate_token(&old_token), unknown_key);
        // Missing keys do not hide what is wrong with the token itself.
        rejects(verifier.validate_token("garbage"), invalid_token);
        let other_algorithm = ed25519.sign(&header(Algorithm::EdDSA, ED_KID), &claims());
        rejects(
            verifier.validate_token(&other_algorithm),
            disallowed_algorithm,
        );

        publisher
            .replace(vec![fixture.approved("new-kid")])
            .expect("replace with a complete RSA set");
        let new_token = fixture.sign("new-kid", &claims());
        rejects(verifier.validate_token(&old_token), unknown_key);
        verifier
            .validate_token(&new_token)
            .expect("refreshed RSA key validates");
        verifier
            .clone()
            .validate_token(&new_token)
            .expect("shared verifier clone sees the same snapshot");

        let unknown_after_refresh = fixture.sign("unknown-kid", &claims());
        rejects(verifier.validate_token(&unknown_after_refresh), unknown_key);
        rejects(
            publisher.replace(vec![
                fixture.approved("new-kid"),
                fixture.approved("new-kid"),
            ]),
            invalid_configuration,
        );
        let last_tick = Duration::from_millis(1);
        tokio::time::advance(lifetime - last_tick).await;
        verifier
            .validate_token(&new_token)
            .expect("refreshed key is usable until its deadline");
        tokio::time::advance(last_tick).await;
        rejects(verifier.validate_token(&new_token), unknown_key);
    }

    #[test]
    fn refreshable_mode_requires_rs256_and_bounded_freshness() {
        let ed25519 = EdKey::generate();
        rejects(
            OidcVerifier::new_refreshable(
                config(vec![ed25519.approved(ED_KID)]),
                Duration::from_secs(1),
            ),
            disallowed_algorithm,
        );
        let fixture = RsaFixture::generate();
        rejects(
            OidcVerifier::new_refreshable(config(vec![fixture.approved(RSA_KID)]), Duration::ZERO),
            invalid_configuration,
        );
        rejects(
            OidcVerifier::new_refreshable(
                config(vec![fixture.approved(RSA_KID)]),
                Duration::from_secs(24 * 60 * 60 + 1),
            ),
            invalid_configuration,
        );
    }

    #[tokio::test]
    async fn key_publisher_closed_waits_for_all_shared_verifiers() {
        let fixture = RsaFixture::generate();
        let (verifier, publisher) = OidcVerifier::new_refreshable(
            config(vec![fixture.approved(RSA_KID)]),
            Duration::from_secs(1),
        )
        .expect("refreshable RSA verifier");
        let clone = verifier.clone();
        let waiter_publisher = publisher.clone();
        let waiter = tokio::spawn(async move {
            waiter_publisher.closed().await;
        });
        drop(clone);
        drop(verifier);
        drop(publisher);
        tokio::time::timeout(Duration::from_secs(1), waiter)
            .await
            .expect("publisher closes after the verifier clones drop")
            .expect("closed waiter task");
    }

    #[test]
    fn a_caller_is_its_issuer_and_subject_and_nothing_else() {
        let caller = |issuer: &str, subject: &str, scope: &str, expires_in| {
            super::ValidatedClaims {
                issuer: issuer.to_owned(),
                subject: subject.to_owned(),
                scopes: [scope.to_owned()].into(),
                expires_at: Utc::now() + chrono::Duration::seconds(expires_in),
            }
            .caller()
        };
        let one = caller("https://a", "one", "x", 10);
        assert_eq!(one, caller("https://a", "one", "y", 900), "another token");
        assert_ne!(one, caller("https://a", "two", "x", 10));
        assert_ne!(one, caller("https://b", "one", "x", 10));
        // Moving a character from one part to the other makes another caller.
        assert_ne!(caller("ab", "c", "x", 10), caller("a", "bc", "x", 10));
        assert_eq!(format!("{one:?}"), "CallerKey", "no trace of who it is");
    }

    /// Keys taken back while a request waits count for it.
    #[tokio::test]
    async fn a_request_that_waited_is_proven_by_the_keys_of_now() {
        let fixture = RsaFixture::generate();
        let (verifier, publisher) = OidcVerifier::new_refreshable(
            config(vec![fixture.approved("old-kid")]),
            Duration::from_secs(60),
        )
        .expect("refreshable RSA verifier");
        let token = format!("Bearer {}", fixture.sign("old-kid", &claims()));
        verifier.identify(&token).expect("a valid token");
        verifier.identify(&token).expect("a remembered one");
        publisher
            .replace(vec![fixture.approved("new-kid")])
            .expect("a new set");
        rejects(verifier.identify(&token), unknown_key);
        rejects(verifier.identify(""), |error| {
            matches!(error, OidcError::MissingBearer)
        });
    }
}
