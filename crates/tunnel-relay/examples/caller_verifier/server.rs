//! Synthetic caller verifier for GitHub issues #405 and #406.
//!
//! This local example uses synthetic credentials only. It binds
//! one configured RS256 public key to exactly workload.example and
//! workload.example/key-1. Key discovery is disabled.
//!
//! Generate a local service key and owner-only mock fixtures:
//!
//!     openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out workload.private.pem
//!     openssl pkey -in workload.private.pem -pubout -out workload.public.pem
//!     cargo run --locked -p tunnel-relay --example caller_verifier -- --generate-fixtures /private/path/fixtures.json --proxy-spki-sha256 DIGEST
//!     cargo run --locked -p tunnel-relay --example caller_verifier -- --socket /private/path/verifier.sock --public-key /private/path/workload.public.pem --fixtures /private/path/fixtures.json
//!
//! The socket accepts one request plus response per connection, with a
//! four-byte big-endian length and UTF-8 JSON payload. Requests are capped at
//! 65,536 bytes, responses at 16,384 bytes, and a call gets two seconds.
//! Connections are handled sequentially. The one-instance replay table holds
//! at most 4,096 live ASAP jti hashes; it denies new tokens while full and
//! forgets entries after token expiry. This replay rule is not cluster-wide.
//!
//! Routes accepted by this example are fixed:
//! - service and delegated: unary/echo:invoke or websocket_upgrade/echo:invoke
//! - service only: http_forward/http:invoke/non-upgrade
//! - delegated only: streaming/echo:invoke/non-upgrade
//! - staff: discovery/devices:list or services:list/non-upgrade
//! - files and exit_group are recognized route names with no grants
//!
//! Each caller kind has a fixed scope set.
//! Service gets echo:invoke and http:invoke. Delegated gets echo:invoke.
//! Staff gets devices:list and services:list. The relay chooses one required
//! identity per route. A request can never select the identity requirement.
//!
//! Proxy mode binds two distinct single-use references to the configured
//! synthetic issuer and SPKI digest. Each covers one kind and operation.
//! The relay authenticates the proxy TLS connection.

use std::collections::HashMap;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use serde::{Deserialize, Serialize, de::Deserializer};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::time::timeout;
use uuid::Uuid;

const SERVICE_ISSUER: &str = "workload.example";
const SERVICE_KID: &str = "workload.example/key-1";
const RELAY_AUDIENCE: &str = "relay.example";
const USER_ISSUER: &str = "people.example";
const USER_SUBJECT: &str = "user-1";
const STAFF_ISSUER: &str = "staff.example";
const STAFF_SUBJECT: &str = "staff-1";
const MAX_ASAP_LIFETIME_SECONDS: u64 = 60;
const MAX_MOCK_LIFETIME_SECONDS: u64 = 300;
const MAX_REQUEST_BYTES: usize = 65_536;
const MAX_RESPONSE_BYTES: usize = 16_384;
const MAX_CREDENTIAL_BYTES: usize = 16_384;
const MAX_OPAQUE_CREDENTIAL_BYTES: usize = 4_096;
const MAX_JTI_BYTES: usize = 256;
const MAX_REPLAY_ENTRIES: usize = 4_096;
const MAX_FIXTURE_BYTES: usize = 16_384;
const CALL_DEADLINE: Duration = Duration::from_secs(2);

#[derive(Debug)]
pub struct ConfigError(&'static str);

impl fmt::Display for ConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.0)
    }
}

impl std::error::Error for ConfigError {}

/// Owner-only synthetic credentials for delegated-user and staff calls.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MockFixtures {
    user_context: MockUserContext,
    staff: MockStaffCredential,
    proxy: MockProxyReference,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct MockUserContext {
    credential: String,
    not_before: u64,
    expires_at: u64,
    audience: String,
    service: String,
    delegated_by: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct MockStaffCredential {
    credential: String,
    not_before: u64,
    expires_at: u64,
    audience: String,
    service: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct MockProxyReference {
    credential: String,
    delegated_credential: String,
    issuer: String,
    not_before: u64,
    expires_at: u64,
    audience: String,
    service: String,
    proxy_spki_sha256: String,
}

impl fmt::Debug for MockFixtures {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MockFixtures")
            .field("user_context", &"[redacted]")
            .field("staff", &"[redacted]")
            .field("proxy", &"[redacted]")
            .finish()
    }
}

impl fmt::Debug for MockUserContext {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MockUserContext")
            .field("credential", &"[redacted]")
            .field("not_before", &self.not_before)
            .field("expires_at", &self.expires_at)
            .field("audience", &self.audience)
            .field("service", &self.service)
            .field("delegated_by", &self.delegated_by)
            .finish()
    }
}

impl fmt::Debug for MockStaffCredential {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MockStaffCredential")
            .field("credential", &"[redacted]")
            .field("not_before", &self.not_before)
            .field("expires_at", &self.expires_at)
            .field("audience", &self.audience)
            .field("service", &self.service)
            .finish()
    }
}

impl fmt::Debug for MockProxyReference {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MockProxyReference")
            .field("credential", &"[redacted]")
            .field("issuer", &self.issuer)
            .field("not_before", &self.not_before)
            .field("expires_at", &self.expires_at)
            .field("audience", &self.audience)
            .field("service", &self.service)
            .field("proxy_spki_sha256", &self.proxy_spki_sha256)
            .finish()
    }
}

impl MockFixtures {
    /// Make random opaque credentials and a proxy reference that expire in
    /// five minutes.
    pub fn generate() -> Result<Self, ConfigError> {
        Self::generate_with_proxy_pin(None)
    }

    /// Generate local fixtures, optionally binding the proxy reference to the
    /// supplied public SHA-256 SPKI digest.
    pub fn generate_with_proxy_pin(proxy_spki_sha256: Option<&str>) -> Result<Self, ConfigError> {
        let now = unix_seconds_now().ok_or(ConfigError("system clock is unavailable"))?;
        let proxy_spki_sha256 = match proxy_spki_sha256 {
            Some(value) if valid_spki_digest(value) => value.to_owned(),
            Some(_) => return Err(ConfigError("proxy SPKI digest is invalid")),
            None => random_spki_digest(),
        };
        Ok(Self::generate_at(now, proxy_spki_sha256))
    }

    /// Return the opaque delegated-user fixture value to a local test caller.
    pub fn user_context_credential(&self) -> &str {
        &self.user_context.credential
    }

    /// Return the separate opaque staff fixture value to a local test caller.
    pub fn staff_credential(&self) -> &str {
        &self.staff.credential
    }

    /// Return the opaque reference for a local protected-proxy test.
    pub fn proxy_credential(&self) -> &str {
        &self.proxy.credential
    }

    /// Return the synthetic proxy pin bound to the mock reference.
    pub fn proxy_spki_sha256(&self) -> &str {
        &self.proxy.proxy_spki_sha256
    }

    fn generate_at(now: u64, proxy_spki_sha256: String) -> Self {
        let expires_at = now.saturating_add(MAX_MOCK_LIFETIME_SECONDS);
        Self {
            user_context: MockUserContext {
                credential: Uuid::new_v4().to_string(),
                not_before: now,
                expires_at,
                audience: RELAY_AUDIENCE.to_owned(),
                service: SERVICE_ISSUER.to_owned(),
                delegated_by: SERVICE_ISSUER.to_owned(),
            },
            staff: MockStaffCredential {
                credential: Uuid::new_v4().to_string(),
                not_before: now,
                expires_at,
                audience: RELAY_AUDIENCE.to_owned(),
                service: SERVICE_ISSUER.to_owned(),
            },
            proxy: MockProxyReference {
                delegated_credential: Uuid::new_v4().to_string(),
                credential: Uuid::new_v4().to_string(),
                issuer: SERVICE_ISSUER.to_owned(),
                not_before: now,
                expires_at,
                audience: RELAY_AUDIENCE.to_owned(),
                service: SERVICE_ISSUER.to_owned(),
                proxy_spki_sha256,
            },
        }
    }

    fn validate(&self) -> Result<(), ConfigError> {
        if !valid_mock_credential(
            &self.user_context.credential,
            self.user_context.not_before,
            self.user_context.expires_at,
            &self.user_context.audience,
            &self.user_context.service,
        ) || self.user_context.delegated_by != SERVICE_ISSUER
        {
            return Err(ConfigError("delegated-user fixture is invalid"));
        }
        if !valid_mock_credential(
            &self.staff.credential,
            self.staff.not_before,
            self.staff.expires_at,
            &self.staff.audience,
            &self.staff.service,
        ) {
            return Err(ConfigError("staff fixture is invalid"));
        }
        if !valid_mock_credential(
            &self.proxy.credential,
            self.proxy.not_before,
            self.proxy.expires_at,
            &self.proxy.audience,
            &self.proxy.service,
        ) || self.proxy.issuer != SERVICE_ISSUER
            || !valid_spki_digest(&self.proxy.proxy_spki_sha256)
        {
            return Err(ConfigError("proxy fixture is invalid"));
        }
        if !valid_mock_credential(
            &self.proxy.delegated_credential,
            self.proxy.not_before,
            self.proxy.expires_at,
            &self.proxy.audience,
            &self.proxy.service,
        ) {
            return Err(ConfigError("delegated proxy fixture is invalid"));
        }
        let credentials = [
            &self.user_context.credential,
            &self.staff.credential,
            &self.proxy.credential,
            &self.proxy.delegated_credential,
        ];
        if credentials
            .iter()
            .enumerate()
            .any(|(i, value)| credentials[..i].contains(value))
        {
            return Err(ConfigError("mock credentials must be distinct"));
        }
        Ok(())
    }
}

fn random_spki_digest() -> String {
    format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
}

fn valid_mock_credential(
    credential: &str,
    not_before: u64,
    expires_at: u64,
    audience: &str,
    service: &str,
) -> bool {
    !credential.is_empty()
        && credential.len() <= MAX_OPAQUE_CREDENTIAL_BYTES
        && !credential.chars().any(char::is_whitespace)
        && expires_at > not_before
        && expires_at.saturating_sub(not_before) <= MAX_MOCK_LIFETIME_SECONDS
        && audience == RELAY_AUDIENCE
        && service == SERVICE_ISSUER
}

/// A verifier instance owns the bounded, process-local single-use replay table.
pub struct Verifier {
    service_key: DecodingKey,
    fixtures: Option<MockFixtures>,
    seen_jti: HashMap<[u8; 32], u64>,
}

impl Verifier {
    /// Bind one static PEM public key to the only accepted ASAP issuer and kid.
    pub fn new(public_key_pem: &[u8], fixtures: Option<MockFixtures>) -> Result<Self, ConfigError> {
        if public_key_pem.is_empty() || public_key_pem.len() > MAX_FIXTURE_BYTES {
            return Err(ConfigError("configured ASAP public key is invalid"));
        }
        let Ok(public_key_text) = std::str::from_utf8(public_key_pem) else {
            return Err(ConfigError("configured ASAP public key is invalid"));
        };
        if public_key_text.contains("PRIVATE KEY")
            || !(public_key_text.contains("-----BEGIN PUBLIC KEY-----")
                || public_key_text.contains("-----BEGIN RSA PUBLIC KEY-----"))
        {
            return Err(ConfigError("configured ASAP public key is invalid"));
        }
        let service_key = DecodingKey::from_rsa_pem(public_key_pem)
            .map_err(|_| ConfigError("configured ASAP public key is invalid"))?;
        if let Some(fixtures) = &fixtures {
            fixtures.validate()?;
        }
        Ok(Self {
            service_key,
            fixtures,
            seen_jti: HashMap::new(),
        })
    }

    fn verify(&mut self, request: Request, now: u64) -> Response {
        let request_id = request.request_id.clone();
        if !request_shape_is_valid(&request) {
            return Response::denied(request_id);
        }
        let Some(verified) = self.authenticate(&request, now) else {
            return Response::denied(request_id);
        };
        if let Some(jti) = &verified.jti
            && !self.remember_jti(jti, verified.actor.expires_at, now)
        {
            return Response::denied(request_id);
        }
        if request.mode == "proxy" {
            // A successful redemption consumes the reference even if the
            // socket closes before the relay receives this decision.
            let Some(fixtures) = self.fixtures.as_mut() else {
                return Response::denied(request_id);
            };
            use zeroize::Zeroize;
            if request.kind == "service" {
                fixtures.proxy.credential.zeroize();
            } else {
                fixtures.proxy.delegated_credential.zeroize();
            }
        }
        Response {
            version: 1,
            request_id,
            accepted: true,
            mode: Some(request.mode),
            mechanism: Some(request.mechanism),
            audience: Some(RELAY_AUDIENCE.to_owned()),
            actor: Some(verified.actor),
            user: verified.user,
        }
    }

    fn authenticate(&self, request: &Request, now: u64) -> Option<Verified> {
        if request.mode != "bearer" && request.mode != "proxy" {
            return None;
        }
        match request.kind.as_str() {
            "service" | "delegated" if request.mechanism == "asap" => {
                let (mut actor, jti) = match request.mode.as_str() {
                    "bearer" => {
                        let (actor, jti) = self.verify_asap(&request.credential, now)?;
                        (actor, Some(jti))
                    }
                    "proxy" => (self.verify_proxy(request, now)?, None),
                    _ => return None,
                };
                if request.kind == "delegated" {
                    actor.scopes = scopes_for("delegated");
                }
                let user = if request.kind == "delegated" {
                    let supplied = request.user_context.as_deref()?;
                    let fixture = &self.fixtures.as_ref()?.user_context;
                    if supplied != fixture.credential
                        || now < fixture.not_before
                        || now >= fixture.expires_at
                        || fixture.audience != RELAY_AUDIENCE
                        || fixture.service != actor.issuer
                        || fixture.delegated_by != actor.issuer
                    {
                        return None;
                    }
                    Some(User {
                        issuer: USER_ISSUER.to_owned(),
                        subject: USER_SUBJECT.to_owned(),
                        not_before: fixture.not_before.max(actor.not_before),
                        expires_at: fixture.expires_at.min(actor.expires_at),
                        audience: RELAY_AUDIENCE.to_owned(),
                        delegated_by: SERVICE_ISSUER.to_owned(),
                        scopes: scopes_for("delegated"),
                    })
                } else {
                    None
                };
                Some(Verified { actor, user, jti })
            }
            "staff"
                if request.mode == "bearer"
                    && request.mechanism == "staff"
                    && request.user_context.is_none() =>
            {
                let fixture = &self.fixtures.as_ref()?.staff;
                if request.credential != fixture.credential
                    || now < fixture.not_before
                    || now >= fixture.expires_at
                    || fixture.audience != RELAY_AUDIENCE
                    || fixture.service != SERVICE_ISSUER
                {
                    return None;
                }
                Some(Verified {
                    actor: Actor {
                        issuer: STAFF_ISSUER.to_owned(),
                        subject: STAFF_SUBJECT.to_owned(),
                        not_before: fixture.not_before,
                        expires_at: fixture.expires_at,
                        scopes: scopes_for("staff"),
                    },
                    user: None,
                    jti: None,
                })
            }
            _ => None,
        }
    }

    fn verify_proxy(&self, request: &Request, now: u64) -> Option<Actor> {
        let fixture = &self.fixtures.as_ref()?.proxy;
        let expected = match (request.kind.as_str(), request.route.as_str()) {
            ("service", "unary") => &fixture.credential,
            ("delegated", "websocket_upgrade") => &fixture.delegated_credential,
            _ => return None,
        };
        if request.credential != *expected
            || request.proxy_spki_sha256.as_deref() != Some(fixture.proxy_spki_sha256.as_str())
            || fixture.issuer != SERVICE_ISSUER
            || fixture.service != SERVICE_ISSUER
            || fixture.audience != RELAY_AUDIENCE
            || now < fixture.not_before
            || now >= fixture.expires_at
        {
            return None;
        }
        Some(Actor {
            issuer: SERVICE_ISSUER.to_owned(),
            subject: SERVICE_ISSUER.to_owned(),
            not_before: fixture.not_before,
            expires_at: fixture.expires_at,
            scopes: scopes_for(&request.kind),
        })
    }

    fn verify_asap(&self, token: &str, now: u64) -> Option<(Actor, String)> {
        if token.is_empty()
            || token.len() > MAX_CREDENTIAL_BYTES
            || token.chars().any(char::is_whitespace)
        {
            return None;
        }
        let header = decode_header(token).ok()?;
        if header.alg != Algorithm::RS256
            || header.kid.as_deref() != Some(SERVICE_KID)
            || header
                .typ
                .as_ref()
                .is_some_and(|typ| !typ.eq_ignore_ascii_case("JWT"))
            || header.crit.is_some()
            || header.jku.is_some()
            || header.jwk.is_some()
            || header.x5u.is_some()
            || header.x5c.is_some()
        {
            return None;
        }
        let mut validation = Validation::new(Algorithm::RS256);
        validation.leeway = 0;
        validation.validate_nbf = true;
        validation.set_issuer(&[SERVICE_ISSUER]);
        validation.set_audience(&[RELAY_AUDIENCE]);
        validation.set_required_spec_claims(&["exp", "iss", "aud"]);
        let claims = decode::<AsapClaims>(token, &self.service_key, &validation)
            .ok()?
            .claims;
        if claims.iss != SERVICE_ISSUER
            || !audience_contains(&claims.aud, RELAY_AUDIENCE)
            || claims.jti.is_empty()
            || claims.jti.len() > MAX_JTI_BYTES
            || claims.jti.chars().any(char::is_control)
            || claims.exp <= claims.iat
            || claims.exp.saturating_sub(claims.iat) > MAX_ASAP_LIFETIME_SECONDS
            || claims.iat > now
        {
            return None;
        }
        let not_before = claims.nbf.unwrap_or(claims.iat);
        if not_before > now || not_before > claims.exp || now >= claims.exp {
            return None;
        }
        Some((
            Actor {
                issuer: SERVICE_ISSUER.to_owned(),
                // ASAP sub is intentionally ignored for service identity.
                subject: SERVICE_ISSUER.to_owned(),
                not_before,
                expires_at: claims.exp,
                scopes: scopes_for("service"),
            },
            claims.jti,
        ))
    }

    fn remember_jti(&mut self, jti: &str, expires_at: u64, now: u64) -> bool {
        self.seen_jti.retain(|_, expiry| *expiry > now);
        let digest: [u8; 32] = Sha256::digest(jti.as_bytes()).into();
        if self.seen_jti.contains_key(&digest) || self.seen_jti.len() >= MAX_REPLAY_ENTRIES {
            return false;
        }
        self.seen_jti.insert(digest, expires_at);
        true
    }
}

fn scopes_for(kind: &str) -> Vec<String> {
    let scopes: &[&str] = match kind {
        "service" => &["echo:invoke", "http:invoke"],
        "delegated" => &["echo:invoke"],
        "staff" => &["devices:list", "services:list"],
        _ => &[],
    };
    scopes.iter().map(|scope| (*scope).to_owned()).collect()
}

fn route_operation_matches(kind: &str, route: &str, operation: &str, is_upgrade: bool) -> bool {
    matches!(
        (kind, route, operation, is_upgrade),
        ("service" | "delegated", "unary", "echo:invoke", false)
            | ("service", "http_forward", "http:invoke", false)
            | ("delegated", "streaming", "echo:invoke", false)
            | (
                "service" | "delegated",
                "websocket_upgrade",
                "echo:invoke",
                true
            )
            | (
                "staff",
                "discovery",
                "devices:list" | "services:list",
                false
            )
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    version: u32,
    request_id: String,
    route: String,
    operation: String,
    is_upgrade: bool,
    mode: String,
    kind: String,
    mechanism: String,
    audience: String,
    credential: String,
    #[serde(default, deserialize_with = "deserialize_present_string")]
    user_context: Option<String>,
    #[serde(default, deserialize_with = "deserialize_present_string")]
    proxy_spki_sha256: Option<String>,
}

fn deserialize_present_string<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    String::deserialize(deserializer).map(Some)
}

fn request_shape_is_valid(request: &Request) -> bool {
    if request.version != 1
        || !valid_request_id(&request.request_id)
        || !route_operation_matches(
            &request.kind,
            &request.route,
            &request.operation,
            request.is_upgrade,
        )
        || request.audience != RELAY_AUDIENCE
        || request.credential.is_empty()
        || request.credential.len() > MAX_CREDENTIAL_BYTES
        || request.credential.chars().any(char::is_whitespace)
    {
        return false;
    }
    if request.user_context.as_deref().is_some_and(|credential| {
        credential.is_empty()
            || credential.len() > MAX_OPAQUE_CREDENTIAL_BYTES
            || credential.chars().any(char::is_whitespace)
    }) {
        return false;
    }

    let mechanism_matches = match request.kind.as_str() {
        "service" | "delegated" => request.mechanism == "asap",
        "staff" => request.mechanism == "staff",
        _ => false,
    };
    let context_matches = match request.kind.as_str() {
        "delegated" => request.user_context.is_some(),
        "service" | "staff" => request.user_context.is_none(),
        _ => false,
    };
    let proxy_digest_matches = match request.mode.as_str() {
        "bearer" => request.proxy_spki_sha256.is_none(),
        "proxy" => request
            .proxy_spki_sha256
            .as_deref()
            .is_some_and(valid_spki_digest),
        _ => false,
    };
    mechanism_matches && context_matches && proxy_digest_matches
}

fn valid_request_id(value: &str) -> bool {
    value.len() == 36 && Uuid::parse_str(value).is_ok_and(|id| id.hyphenated().to_string() == value)
}

fn valid_spki_digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn audience_contains(audience: &Value, expected: &str) -> bool {
    match audience {
        Value::String(value) => value == expected,
        Value::Array(values) => {
            values.iter().all(Value::is_string)
                && values.iter().any(|value| value.as_str() == Some(expected))
        }
        _ => false,
    }
}

#[derive(Deserialize)]
struct AsapClaims {
    iss: String,
    aud: Value,
    exp: u64,
    iat: u64,
    jti: String,
    #[serde(default, deserialize_with = "deserialize_present_u64")]
    nbf: Option<u64>,
    #[serde(default, rename = "sub")]
    _sub: Option<String>,
}

fn deserialize_present_u64<'de, D>(deserializer: D) -> Result<Option<u64>, D::Error>
where
    D: Deserializer<'de>,
{
    u64::deserialize(deserializer).map(Some)
}

struct Verified {
    actor: Actor,
    user: Option<User>,
    jti: Option<String>,
}

#[derive(Serialize)]
struct Response {
    version: u32,
    request_id: String,
    accepted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mechanism: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    audience: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    actor: Option<Actor>,
    #[serde(skip_serializing_if = "Option::is_none")]
    user: Option<User>,
}

impl Response {
    fn denied(request_id: String) -> Self {
        Self {
            version: 1,
            request_id,
            accepted: false,
            mode: None,
            mechanism: None,
            audience: None,
            actor: None,
            user: None,
        }
    }
}

#[derive(Serialize)]
struct Actor {
    issuer: String,
    subject: String,
    not_before: u64,
    expires_at: u64,
    scopes: Vec<String>,
}

#[derive(Serialize)]
struct User {
    issuer: String,
    subject: String,
    not_before: u64,
    expires_at: u64,
    audience: String,
    delegated_by: String,
    scopes: Vec<String>,
}

/// Handle one bounded request and write one response. The peer UID must equal
/// this process's effective UID. Errors close the connection; well-formed
/// authentication denials receive the minimal negative response.
pub async fn serve_one(mut stream: UnixStream, verifier: &mut Verifier) -> io::Result<()> {
    let peer_uid = stream.peer_cred()?.uid();
    let our_uid = rustix::process::geteuid().as_raw();
    if peer_uid != our_uid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "caller verifier peer UID is not allowed",
        ));
    }
    serve_one_with_deadline(&mut stream, verifier, CALL_DEADLINE).await
}

async fn serve_one_with_deadline(
    stream: &mut UnixStream,
    verifier: &mut Verifier,
    deadline: Duration,
) -> io::Result<()> {
    match timeout(deadline, serve_one_inner(stream, verifier)).await {
        Ok(result) => result,
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "caller verifier deadline elapsed",
        )),
    }
}

async fn serve_one_inner(stream: &mut UnixStream, verifier: &mut Verifier) -> io::Result<()> {
    let mut length = [0_u8; 4];
    stream.read_exact(&mut length).await?;
    let request_len = u32::from_be_bytes(length) as usize;
    if request_len == 0 || request_len > MAX_REQUEST_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "caller verifier request length is invalid",
        ));
    }
    let mut body = zeroize::Zeroizing::new(vec![0_u8; request_len]);
    stream.read_exact(&mut body).await?;
    let request: Request = serde_json::from_slice(&body).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "caller verifier request is invalid",
        )
    })?;
    if !valid_request_id(&request.request_id) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "caller verifier request ID is invalid",
        ));
    }
    let response = verifier.verify(
        request,
        unix_seconds_now().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "caller verifier clock is unavailable",
            )
        })?,
    );
    let response_body = serde_json::to_vec(&response).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "caller verifier response is invalid",
        )
    })?;
    if response_body.is_empty() || response_body.len() > MAX_RESPONSE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "caller verifier response length is invalid",
        ));
    }
    stream
        .write_all(&(response_body.len() as u32).to_be_bytes())
        .await?;
    stream.write_all(&response_body).await?;
    stream.shutdown().await
}

fn unix_seconds_now() -> Option<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|duration| duration.as_secs())
}

pub async fn run_cli() -> Result<(), &'static str> {
    match parse_cli(std::env::args().skip(1))? {
        Cli::Help => {
            println!(
                "Usage:\n  caller_verifier --generate-fixtures PATH [--proxy-spki-sha256 DIGEST]\n  caller_verifier --socket PATH --public-key PEM [--fixtures PATH]\n\nFixture files are created owner-only and contain random local mock credentials."
            );
            Ok(())
        }
        Cli::GenerateFixtures(path, proxy_pin) => {
            let fixtures = MockFixtures::generate_with_proxy_pin(proxy_pin.as_deref())
                .map_err(|_| "could not generate fixtures")?;
            write_fixture_file(&path, &fixtures)?;
            println!("wrote owner-only synthetic fixture file");
            Ok(())
        }
        Cli::Serve {
            socket,
            public_key,
            fixtures,
        } => {
            let mut public_key_pem = Vec::new();
            File::open(public_key)
                .and_then(|file| {
                    file.take((MAX_FIXTURE_BYTES + 1) as u64)
                        .read_to_end(&mut public_key_pem)
                })
                .map_err(|_| "could not read public key")?;
            let fixtures = fixtures.map(|path| read_fixture_file(&path)).transpose()?;
            let mut verifier = Verifier::new(&public_key_pem, fixtures)
                .map_err(|_| "verifier configuration is invalid")?;
            let listener = UnixListener::bind(&socket).map_err(|_| "could not bind socket")?;
            if fs::set_permissions(&socket, fs::Permissions::from_mode(0o600)).is_err() {
                let _ = fs::remove_file(&socket);
                return Err("could not protect socket permissions");
            }
            println!("caller verifier listening");
            let result = serve_listener(listener, &mut verifier).await;
            let _ = fs::remove_file(&socket);
            result
        }
    }
}

async fn serve_listener(
    listener: UnixListener,
    verifier: &mut Verifier,
) -> Result<(), &'static str> {
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (stream, _) = accepted.map_err(|_| "socket accept failed")?;
                // This example runs the relay and verifier under one local
                // account in a private directory.
                if stream.peer_cred().is_ok_and(|peer| peer.uid() == rustix::process::geteuid().as_raw()) {
                    let _ = serve_one(stream, verifier).await;
                }
            }
            signal = tokio::signal::ctrl_c() => {
                signal.map_err(|_| "signal handler failed")?;
                return Ok(());
            }
        }
    }
}

enum Cli {
    Help,
    GenerateFixtures(PathBuf, Option<String>),
    Serve {
        socket: PathBuf,
        public_key: PathBuf,
        fixtures: Option<PathBuf>,
    },
}

fn parse_cli(args: impl Iterator<Item = String>) -> Result<Cli, &'static str> {
    let mut socket = None;
    let mut public_key = None;
    let mut fixtures = None;
    let mut generate_fixtures = None;
    let mut proxy_pin = None;
    let mut args = args.peekable();
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--help" | "-h" => return Ok(Cli::Help),
            "--socket" => set_once(&mut socket, args.next(), "--socket requires a path")?,
            "--public-key" => {
                set_once(&mut public_key, args.next(), "--public-key requires a path")?;
            }
            "--fixtures" => {
                set_once(&mut fixtures, args.next(), "--fixtures requires a path")?;
            }
            "--generate-fixtures" => {
                set_once(
                    &mut generate_fixtures,
                    args.next(),
                    "--generate-fixtures requires a path",
                )?;
            }
            "--proxy-spki-sha256" => {
                if proxy_pin.is_some() {
                    return Err("a command-line option was repeated");
                }
                let value = args.next().ok_or("--proxy-spki-sha256 requires a digest")?;
                if !valid_spki_digest(&value) {
                    return Err("--proxy-spki-sha256 must be 64 hexadecimal characters");
                }
                proxy_pin = Some(value);
            }
            _ => return Err("unknown command-line option"),
        }
    }
    if let Some(path) = generate_fixtures {
        if socket.is_some() || public_key.is_some() || fixtures.is_some() {
            return Err("fixture generation cannot be combined with serving options");
        }
        return Ok(Cli::GenerateFixtures(path, proxy_pin));
    }
    if proxy_pin.is_some() {
        return Err("--proxy-spki-sha256 is only valid with --generate-fixtures");
    }
    match (socket, public_key) {
        (Some(socket), Some(public_key)) => Ok(Cli::Serve {
            socket,
            public_key,
            fixtures,
        }),
        _ => Err("both --socket and --public-key are required"),
    }
}

fn set_once(
    slot: &mut Option<PathBuf>,
    value: Option<String>,
    missing: &'static str,
) -> Result<(), &'static str> {
    let value = value.ok_or(missing)?;
    if slot.replace(PathBuf::from(value)).is_some() {
        return Err("a command-line option was repeated");
    }
    Ok(())
}

fn write_fixture_file(path: &Path, fixtures: &MockFixtures) -> Result<(), &'static str> {
    let encoded = serde_json::to_vec_pretty(fixtures).map_err(|_| "could not encode fixtures")?;
    if encoded.len() > MAX_FIXTURE_BYTES {
        return Err("fixture file is too large");
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|_| "could not create fixture file")?;
    if file.write_all(&encoded).is_err() || file.sync_all().is_err() {
        drop(file);
        let _ = fs::remove_file(path);
        return Err("could not write fixture file");
    }
    Ok(())
}

fn read_fixture_file(path: &Path) -> Result<MockFixtures, &'static str> {
    let file = File::open(path).map_err(|_| "could not open fixture file")?;
    let metadata = file
        .metadata()
        .map_err(|_| "could not inspect fixture file")?;
    let our_uid = rustix::process::geteuid().as_raw();
    if !metadata.is_file() || metadata.uid() != our_uid || metadata.mode() & 0o077 != 0 {
        return Err("fixture file must be owner-only and owned by this user");
    }
    let mut bytes = Vec::new();
    file.take((MAX_FIXTURE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "could not read fixture file")?;
    if bytes.is_empty() || bytes.len() > MAX_FIXTURE_BYTES {
        return Err("fixture file length is invalid");
    }
    let fixtures: MockFixtures =
        serde_json::from_slice(&bytes).map_err(|_| "fixture file is invalid")?;
    fixtures.validate().map_err(|_| "fixture file is invalid")?;
    Ok(fixtures)
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsonwebtoken::{EncodingKey, Header, encode};
    use serde_json::json;

    #[derive(Serialize)]
    struct TestClaims {
        iss: String,
        aud: Value,
        iat: u64,
        exp: u64,
        jti: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        nbf: Option<u64>,
        sub: Option<String>,
    }

    struct TestKey {
        public_pem: String,
        private: EncodingKey,
    }

    fn test_key() -> TestKey {
        let pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_RSA_SHA256)
            .expect("ephemeral RSA key generation succeeds");
        let private = EncodingKey::from_rsa_pem(pair.serialize_pem().as_bytes())
            .expect("ephemeral RSA private PEM parses");
        TestKey {
            public_pem: pair.public_key_pem(),
            private,
        }
    }

    fn token(key: &EncodingKey, alg: Algorithm, kid: &str, claims: &TestClaims) -> String {
        let mut header = Header::new(alg);
        header.kid = Some(kid.to_owned());
        encode(&header, claims, key).expect("test JWT encoding succeeds")
    }

    fn valid_claims(now: u64, jti: String) -> TestClaims {
        TestClaims {
            iss: SERVICE_ISSUER.to_owned(),
            aud: Value::String(RELAY_AUDIENCE.to_owned()),
            iat: now,
            exp: now.saturating_add(30),
            jti: Some(jti),
            nbf: Some(now),
            sub: Some("untrusted-subject.example".to_owned()),
        }
    }

    fn default_route(kind: &str) -> &'static str {
        match kind {
            "service" => "unary",
            "delegated" => "streaming",
            "staff" => "discovery",
            _ => "unknown",
        }
    }

    fn default_operation(kind: &str, route: &str) -> &'static str {
        match (kind, route) {
            ("service", "http_forward") => "http:invoke",
            ("service" | "delegated", "unary" | "websocket_upgrade")
            | ("delegated", "streaming") => "echo:invoke",
            ("staff", "discovery") => "devices:list",
            _ => "unknown",
        }
    }

    fn request_on_route(
        kind: &str,
        route: &str,
        mechanism: &str,
        credential: &str,
        user_context: Option<&str>,
        mode: &str,
    ) -> Value {
        let mut request = json!({
            "version": 1,
            "request_id": Uuid::new_v4().to_string(),
            "route": route,
            "operation": default_operation(kind, route),
            "is_upgrade": route == "websocket_upgrade",
            "mode": mode,
            "kind": kind,
            "mechanism": mechanism,
            "audience": RELAY_AUDIENCE,
            "credential": credential,
        });
        if let Some(user_context) = user_context {
            request["user_context"] = json!(user_context);
        }
        if mode == "proxy" {
            request["proxy_spki_sha256"] = json!("0".repeat(64));
        }
        request
    }

    fn request(kind: &str, mechanism: &str, credential: &str, user_context: Option<&str>) -> Value {
        request_on_route(
            kind,
            default_route(kind),
            mechanism,
            credential,
            user_context,
            "bearer",
        )
    }

    async fn call(verifier: Verifier, request: Value) -> (Value, Verifier) {
        let (server, mut client) = UnixStream::pair().expect("Unix socket pair opens");
        let task = tokio::spawn(async move {
            let mut verifier = verifier;
            let _ = serve_one(server, &mut verifier).await;
            verifier
        });
        let body = serde_json::to_vec(&request).expect("test request encodes");
        client
            .write_all(&(body.len() as u32).to_be_bytes())
            .await
            .expect("request length writes");
        client.write_all(&body).await.expect("request body writes");
        client.shutdown().await.expect("request side shuts down");
        let mut length = [0; 4];
        client
            .read_exact(&mut length)
            .await
            .expect("response length reads");
        let mut response = vec![0; u32::from_be_bytes(length) as usize];
        client
            .read_exact(&mut response)
            .await
            .expect("response body reads");
        let verifier = task.await.expect("server task completes");
        (
            serde_json::from_slice(&response).expect("response JSON parses"),
            verifier,
        )
    }

    #[tokio::test]
    async fn service_identity_uses_issuer_and_replay_is_single_use() {
        let key = test_key();
        let now = unix_seconds_now().expect("system clock is available");
        let claims = valid_claims(now, Uuid::new_v4().to_string());
        let service_token = token(&key.private, Algorithm::RS256, SERVICE_KID, &claims);
        let verifier =
            Verifier::new(key.public_pem.as_bytes(), None).expect("static public key configures");

        let (response, verifier) =
            call(verifier, request("service", "asap", &service_token, None)).await;
        assert_eq!(response["accepted"], true);
        assert_eq!(response["actor"]["issuer"], SERVICE_ISSUER);
        assert_eq!(response["actor"]["subject"], SERVICE_ISSUER);
        assert_eq!(
            response["actor"]["scopes"],
            json!(["echo:invoke", "http:invoke"])
        );

        let (replay, _) = call(verifier, request("service", "asap", &service_token, None)).await;
        assert_eq!(replay["accepted"], false);
    }

    #[test]
    fn fixture_generation_binds_proxy_reference_to_supplied_pin() {
        let pin = "ab".repeat(32);
        let fixtures =
            MockFixtures::generate_with_proxy_pin(Some(&pin)).expect("fixture generation succeeds");
        assert_eq!(fixtures.proxy_spki_sha256(), pin.as_str());
        assert_ne!(
            fixtures.proxy_credential(),
            fixtures.user_context_credential()
        );
        assert_ne!(fixtures.proxy_credential(), fixtures.staff_credential());
    }

    #[test]
    fn fixture_service_bindings_are_fixed() {
        let mut fixtures = MockFixtures::generate().expect("synthetic fixtures generate");
        fixtures.user_context.delegated_by = "other.example".to_owned();
        assert!(fixtures.validate().is_err());

        let mut fixtures = MockFixtures::generate().expect("synthetic fixtures generate");
        fixtures.staff.service = "other.example".to_owned();
        assert!(fixtures.validate().is_err());
    }

    #[tokio::test]
    async fn delegated_user_and_staff_credentials_are_separate() {
        let key = test_key();
        let fixtures = MockFixtures::generate().expect("synthetic fixtures generate");
        let now = unix_seconds_now().expect("system clock is available");
        let delegated_claims = valid_claims(now, Uuid::new_v4().to_string());
        let delegated_token = token(
            &key.private,
            Algorithm::RS256,
            SERVICE_KID,
            &delegated_claims,
        );
        let staff_credential = fixtures.staff_credential().to_owned();
        let user_context = fixtures.user_context_credential().to_owned();
        let proxy_credential = fixtures.proxy_credential().to_owned();
        let delegated_reference = fixtures.proxy.delegated_credential.clone();
        let proxy_pin = fixtures.proxy_spki_sha256().to_owned();
        let verifier = Verifier::new(key.public_pem.as_bytes(), Some(fixtures))
            .expect("fixture verifier configures");

        let (missing_context, verifier) = call(
            verifier,
            request("delegated", "asap", &delegated_token, None),
        )
        .await;
        assert_eq!(missing_context["accepted"], false);
        let (delegated, verifier) = call(
            verifier,
            request("delegated", "asap", &delegated_token, Some(&user_context)),
        )
        .await;
        assert_eq!(delegated["accepted"], true);
        assert_eq!(delegated["actor"]["subject"], SERVICE_ISSUER);
        assert_eq!(delegated["user"]["issuer"], USER_ISSUER);
        assert_eq!(delegated["user"]["subject"], USER_SUBJECT);
        assert_eq!(delegated["user"]["delegated_by"], SERVICE_ISSUER);
        assert_eq!(delegated["user"]["scopes"], json!(["echo:invoke"]));

        let (staff, verifier) =
            call(verifier, request("staff", "staff", &staff_credential, None)).await;
        assert_eq!(staff["accepted"], true);
        assert_eq!(staff["mechanism"], "staff");
        assert_eq!(staff["actor"]["issuer"], STAFF_ISSUER);
        assert_eq!(staff["actor"]["subject"], STAFF_SUBJECT);
        assert_eq!(
            staff["actor"]["scopes"],
            json!(["devices:list", "services:list"])
        );
        assert!(staff.get("user").is_none());

        let mut wrong_pin_request =
            request_on_route("service", "unary", "asap", &proxy_credential, None, "proxy");
        let wrong_pin = if proxy_pin == "0".repeat(64) {
            "1".repeat(64)
        } else {
            "0".repeat(64)
        };
        wrong_pin_request["proxy_spki_sha256"] = json!(wrong_pin);
        let (wrong_pin_response, verifier) = call(verifier, wrong_pin_request).await;
        assert_eq!(wrong_pin_response["accepted"], false);

        let mut proxy_request =
            request_on_route("service", "unary", "asap", &proxy_credential, None, "proxy");
        proxy_request["proxy_spki_sha256"] = json!(&proxy_pin);
        let (proxy, verifier) = call(verifier, proxy_request.clone()).await;
        let (replay, verifier) = call(verifier, proxy_request).await;
        assert_eq!(replay["accepted"], false);
        assert_eq!(proxy["accepted"], true);
        assert_eq!(proxy["actor"]["issuer"], SERVICE_ISSUER);
        assert_eq!(
            proxy["actor"]["scopes"],
            json!(["echo:invoke", "http:invoke"])
        );

        let mut delegated_proxy = request_on_route(
            "delegated",
            "websocket_upgrade",
            "asap",
            &delegated_reference,
            Some(&user_context),
            "proxy",
        );
        delegated_proxy["proxy_spki_sha256"] = json!(&proxy_pin);
        let (delegated_proxy, verifier) = call(verifier, delegated_proxy).await;
        assert_eq!(delegated_proxy["accepted"], true);
        assert_eq!(delegated_proxy["user"]["subject"], USER_SUBJECT);
        assert_eq!(delegated_proxy["actor"]["scopes"], json!(["echo:invoke"]));

        let fake_reference = Uuid::new_v4().to_string();
        let mut pin_only_request =
            request_on_route("service", "unary", "asap", &fake_reference, None, "proxy");
        pin_only_request["proxy_spki_sha256"] = json!(&proxy_pin);
        let (pin_only_response, verifier) = call(verifier, pin_only_request).await;
        assert_eq!(pin_only_response["accepted"], false);

        let (staff_fallback, _) = call(
            verifier,
            request("delegated", "asap", &staff_credential, Some(&user_context)),
        )
        .await;
        assert_eq!(staff_fallback["accepted"], false);
    }

    #[tokio::test]
    async fn expired_user_context_and_staff_fixture_are_denied() {
        let key = test_key();
        let mut fixtures = MockFixtures::generate().expect("synthetic fixtures generate");
        let now = unix_seconds_now().expect("system clock is available");
        fixtures.user_context.not_before = now.saturating_sub(60);
        fixtures.user_context.expires_at = now.saturating_sub(1);
        fixtures.staff.not_before = now.saturating_sub(60);
        fixtures.staff.expires_at = now.saturating_sub(1);
        let user_context = fixtures.user_context_credential().to_owned();
        let staff_credential = fixtures.staff_credential().to_owned();
        let service_token = token(
            &key.private,
            Algorithm::RS256,
            SERVICE_KID,
            &valid_claims(now, Uuid::new_v4().to_string()),
        );
        let verifier = Verifier::new(key.public_pem.as_bytes(), Some(fixtures))
            .expect("expired bounded fixtures still configure");

        let (delegated, verifier) = call(
            verifier,
            request("delegated", "asap", &service_token, Some(&user_context)),
        )
        .await;
        assert_eq!(delegated["accepted"], false);
        let (staff, _) = call(verifier, request("staff", "staff", &staff_credential, None)).await;
        assert_eq!(staff["accepted"], false);
    }

    #[tokio::test]
    async fn fixed_routes_do_not_let_unknown_names_select_permissions() {
        let key = test_key();
        let now = unix_seconds_now().expect("system clock is available");
        let claims = valid_claims(now, Uuid::new_v4().to_string());
        let service_token = token(&key.private, Algorithm::RS256, SERVICE_KID, &claims);
        let verifier =
            Verifier::new(key.public_pem.as_bytes(), None).expect("static public key configures");

        let (unknown, verifier) = call(
            verifier,
            request_on_route(
                "service",
                "unlisted",
                "asap",
                &service_token,
                None,
                "bearer",
            ),
        )
        .await;
        assert_eq!(unknown["accepted"], false);

        let mut wrong_operation_request =
            request_on_route("service", "unary", "asap", &service_token, None, "bearer");
        wrong_operation_request["operation"] = json!("http:invoke");
        let (wrong_operation, verifier) = call(verifier, wrong_operation_request).await;
        assert_eq!(wrong_operation["accepted"], false);

        let mut wrong_upgrade_request =
            request_on_route("service", "unary", "asap", &service_token, None, "bearer");
        wrong_upgrade_request["is_upgrade"] = json!(true);
        let (wrong_upgrade, verifier) = call(verifier, wrong_upgrade_request).await;
        assert_eq!(wrong_upgrade["accepted"], false);

        let mut wrong_role_request = request("service", "asap", &service_token, None);
        wrong_role_request["route"] = json!("discovery");
        wrong_role_request["operation"] = json!("devices:list");
        let (wrong_role, verifier) = call(verifier, wrong_role_request).await;
        assert_eq!(wrong_role["accepted"], false);

        let (proxy, verifier) = call(
            verifier,
            request_on_route("service", "unary", "asap", &service_token, None, "proxy"),
        )
        .await;
        assert_eq!(proxy["accepted"], false);

        // The same fresh token still works for the authorized operation.
        let (response, _) = call(
            verifier,
            request_on_route(
                "service",
                "http_forward",
                "asap",
                &service_token,
                None,
                "bearer",
            ),
        )
        .await;
        assert_eq!(response["accepted"], true);
        assert_eq!(
            response["actor"]["scopes"],
            json!(["echo:invoke", "http:invoke"])
        );
    }

    #[tokio::test]
    async fn replacing_the_issuer_key_rejects_an_unspent_old_signature() {
        let old = test_key();
        let current = test_key();
        let now = unix_seconds_now().unwrap();
        let claims = valid_claims(now, Uuid::new_v4().to_string());
        let old_token = token(&old.private, Algorithm::RS256, SERVICE_KID, &claims);
        let current_token = token(&current.private, Algorithm::RS256, SERVICE_KID, &claims);
        let before = Verifier::new(old.public_pem.as_bytes(), None).unwrap();
        assert!(before.verify_asap(&old_token, now).is_some());
        let after = Verifier::new(current.public_pem.as_bytes(), None).unwrap();
        let (old_reply, after) = call(after, request("service", "asap", &old_token, None)).await;
        assert_eq!(old_reply["accepted"], false);
        let (new_reply, _) = call(after, request("service", "asap", &current_token, None)).await;
        assert_eq!(new_reply["accepted"], true);
    }

    #[test]
    fn expiry_is_exclusive_and_a_full_replay_table_never_evicts_a_live_entry() {
        let key = test_key();
        let mut verifier = Verifier::new(key.public_pem.as_bytes(), None).unwrap();
        let now = unix_seconds_now().unwrap();
        let claims = valid_claims(now, Uuid::new_v4().to_string());
        let value = token(&key.private, Algorithm::RS256, SERVICE_KID, &claims);
        assert!(verifier.verify_asap(&value, claims.exp - 1).is_some());
        assert!(verifier.verify_asap(&value, claims.exp).is_none());
        verifier.seen_jti = (0..MAX_REPLAY_ENTRIES)
            .map(|i| (Sha256::digest(i.to_string().as_bytes()).into(), now + 1))
            .collect();
        assert!(!verifier.remember_jti("extra", now + 10, now));
        assert!(!verifier.remember_jti("0", now + 10, now));
        assert_eq!(verifier.seen_jti.len(), MAX_REPLAY_ENTRIES);
        assert!(verifier.remember_jti("extra", now + 10, now + 1));
        assert_eq!(verifier.seen_jti.len(), 1);
    }

    #[tokio::test]
    async fn wrong_asap_bindings_and_lifetimes_are_denied() {
        let key = test_key();
        let wrong_key = test_key();
        let now = unix_seconds_now().expect("system clock is available");
        let mut verifier =
            Verifier::new(key.public_pem.as_bytes(), None).expect("static public key configures");

        let mut wrong_issuer_claims = valid_claims(now, Uuid::new_v4().to_string());
        wrong_issuer_claims.iss = "other.example".to_owned();
        let mut wrong_audience_claims = valid_claims(now, Uuid::new_v4().to_string());
        wrong_audience_claims.aud = Value::String("other.example".to_owned());
        let mut long_lived_claims = valid_claims(now, Uuid::new_v4().to_string());
        long_lived_claims.exp = now.saturating_add(MAX_ASAP_LIFETIME_SECONDS + 1);
        let mut expired_claims = valid_claims(now, Uuid::new_v4().to_string());
        expired_claims.iat = now.saturating_sub(2);
        expired_claims.exp = now.saturating_sub(1);
        let mut future_claims = valid_claims(now, Uuid::new_v4().to_string());
        future_claims.iat = now.saturating_add(20);
        future_claims.exp = now.saturating_add(30);
        let mut not_yet_valid = valid_claims(now, Uuid::new_v4().to_string());
        not_yet_valid.nbf = Some(now + 20);
        let mut missing_jti = valid_claims(now, Uuid::new_v4().to_string());
        missing_jti.jti = None;
        let bad_tokens = [
            token(&key.private, Algorithm::RS256, SERVICE_KID, &missing_jti),
            token(&key.private, Algorithm::RS256, SERVICE_KID, &not_yet_valid),
            token(
                &key.private,
                Algorithm::RS256,
                SERVICE_KID,
                &valid_claims(now, String::new()),
            ),
            token(
                &key.private,
                Algorithm::RS256,
                SERVICE_KID,
                &wrong_issuer_claims,
            ),
            token(
                &key.private,
                Algorithm::RS256,
                SERVICE_KID,
                &wrong_audience_claims,
            ),
            token(
                &key.private,
                Algorithm::RS256,
                SERVICE_KID,
                &long_lived_claims,
            ),
            token(&key.private, Algorithm::RS256, SERVICE_KID, &expired_claims),
            token(&key.private, Algorithm::RS256, SERVICE_KID, &future_claims),
            token(
                &key.private,
                Algorithm::RS256,
                "other.example/key-1",
                &valid_claims(now, Uuid::new_v4().to_string()),
            ),
            token(
                &wrong_key.private,
                Algorithm::RS256,
                SERVICE_KID,
                &valid_claims(now, Uuid::new_v4().to_string()),
            ),
            token(
                &key.private,
                Algorithm::RS384,
                SERVICE_KID,
                &valid_claims(now, Uuid::new_v4().to_string()),
            ),
        ];
        for bad_token in bad_tokens {
            let (response, next) =
                call(verifier, request("service", "asap", &bad_token, None)).await;
            assert_eq!(response["accepted"], false);
            verifier = next;
        }

        let mut oidc_claims = valid_claims(now, Uuid::new_v4().to_string());
        oidc_claims.iss = "oidc.example".to_owned();
        let oidc_token = token(&key.private, Algorithm::RS256, SERVICE_KID, &oidc_claims);
        let (response, _) = call(verifier, request("service", "asap", &oidc_token, None)).await;
        assert_eq!(response["accepted"], false);
    }

    #[tokio::test]
    async fn incomplete_frame_times_out_and_closes() {
        let key = test_key();
        let verifier =
            Verifier::new(key.public_pem.as_bytes(), None).expect("static public key configures");
        let (mut server, mut client) = UnixStream::pair().expect("Unix socket pair opens");
        let task = tokio::spawn(async move {
            let mut verifier = verifier;
            let result =
                serve_one_with_deadline(&mut server, &mut verifier, Duration::from_millis(10))
                    .await;
            (result, verifier)
        });
        let mut response = [0_u8; 1];
        let read = client
            .read(&mut response)
            .await
            .expect("closed read completes");
        let (result, _) = task.await.expect("server task completes");
        assert_eq!(read, 0);
        assert_eq!(
            result.expect_err("deadline is reported").kind(),
            io::ErrorKind::TimedOut
        );
    }

    #[tokio::test]
    async fn unknown_rpc_fields_close_the_connection() {
        let key = test_key();
        let verifier =
            Verifier::new(key.public_pem.as_bytes(), None).expect("static public key configures");
        let (server, mut client) = UnixStream::pair().expect("Unix socket pair opens");
        let task = tokio::spawn(async move {
            let mut verifier = verifier;
            serve_one(server, &mut verifier).await
        });
        let body = serde_json::to_vec(&json!({
            "version": 1,
            "request_id": Uuid::new_v4().to_string(),
            "route": "unary",
            "operation": "echo:invoke",
            "is_upgrade": false,
            "mode": "bearer",
            "kind": "service",
            "mechanism": "asap",
            "audience": RELAY_AUDIENCE,
            "credential": Uuid::new_v4().to_string(),
            "extra": "not allowed"
        }))
        .expect("test request encodes");
        client
            .write_all(&(body.len() as u32).to_be_bytes())
            .await
            .expect("request length writes");
        client.write_all(&body).await.expect("request body writes");
        let mut byte = [0_u8; 1];
        assert_eq!(client.read(&mut byte).await.expect("close reads"), 0);
        assert_eq!(
            task.await
                .expect("server task completes")
                .expect_err("unknown request field closes")
                .kind(),
            io::ErrorKind::InvalidData
        );
    }
}
