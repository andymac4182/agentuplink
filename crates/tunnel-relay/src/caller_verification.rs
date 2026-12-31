//! Optional process boundary for caller authentication.
//!
//! Only the local verifier understands credentials. The relay chooses which
//! identity a route requires, caps its permissions, and resolves the verified
//! issuer and subject through the ordinary catalog. This protocol supplies no
//! tenant, device, owner or grant.

pub mod protocol;
mod provider;
pub use provider::caller_auth;
#[cfg(unix)]
mod socket;

use chrono::{DateTime, Utc};
use protocol::{Kind, Mode, Reply, Request};
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};
use tokio::sync::Semaphore;
use tunnel_catalog::{
    MAX_CALLER_CREDENTIAL_BYTES, MAX_CALLER_ISSUER_NAMESPACES, MAX_CALLER_PERMISSION_BYTES,
    MAX_CALLER_PERMISSIONS, VerifiedTransportIdentity,
};
use tunnel_transport::SpkiSha256;
use uuid::Uuid;

/// Explicit, opt-in local verifier. Each route has exactly one policy.
/// A verifier may run under a separate operating system account.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifierConfig {
    socket: PathBuf,
    verifier_uid: u32,
    audience: String,
    mode: Mode,
    #[serde(default)]
    proxy_spki_sha256: Vec<String>,
    #[serde(default = "default_timeout_ms")]
    timeout_ms: u64,
    #[serde(default = "default_max_in_flight")]
    max_in_flight: usize,
    /// Without an entry here, a failed or unconfigured route can never
    /// present its credentials to the OIDC verifier.
    #[serde(default)]
    oidc_routes: Vec<String>,
    policy: Vec<Policy>,
}

fn default_timeout_ms() -> u64 {
    500
}

fn default_max_in_flight() -> usize {
    32
}

impl std::fmt::Debug for VerifierConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifierConfig")
            .field("mode", &self.mode)
            .field("policy_count", &self.policy.len())
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    routes: Vec<String>,
    kind: Kind,
    mechanism: String,
    issuers: Vec<String>,
    user_issuer: Option<String>,
    scopes: Vec<String>,
}

fn valid_route(name: &str) -> bool {
    provider::route(name).is_some()
}

fn identity(value: &str) -> bool {
    (1..=1024).contains(&value.len())
        && value.trim() == value
        && !value.chars().any(char::is_control)
}

fn distinct(values: &[String], max: usize, valid: impl Fn(&str) -> bool) -> bool {
    (1..=max).contains(&values.len())
        && values.iter().all(|v| valid(v))
        && values.iter().collect::<BTreeSet<_>>().len() == values.len()
}

fn scopes(values: &[String]) -> bool {
    distinct(values, MAX_CALLER_PERMISSIONS, |scope| {
        scope.len() <= MAX_CALLER_PERMISSION_BYTES
            && !scope.is_empty()
            && scope
                .bytes()
                .all(|b| b.is_ascii_graphic() && b != b'*' && b != b',')
    })
}

impl VerifierConfig {
    pub(crate) fn uses_oidc(&self) -> bool {
        !self.oidc_routes.is_empty()
    }

    pub(crate) fn proxy_pins(&self) -> Result<Option<Arc<[SpkiSha256]>>, &'static str> {
        if self.mode != Mode::Proxy {
            return Ok(None);
        }
        let invalid = "caller_verification needs one or two distinct lower-case proxy SPKI pins";
        if !distinct(&self.proxy_spki_sha256, 2, |s| s.len() == 64) {
            return Err(invalid);
        }
        let pins = self
            .proxy_spki_sha256
            .iter()
            .map(|pin| {
                crate::startup::decode_hex_digest(pin)
                    .map(SpkiSha256::from_bytes)
                    .filter(|digest| digest.to_hex() == *pin)
                    .ok_or(invalid)
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Some(pins.into()))
    }

    /// Structural checks only. No socket is opened by check-serve-config.
    pub(crate) fn validate(
        &self,
        oidc_issuer: &str,
        consumer_mtls: bool,
    ) -> Result<(), &'static str> {
        if !cfg!(unix)
            || !self.socket.is_absolute()
            || self.socket.as_os_str().as_encoded_bytes().len() > 103
            || self
                .socket
                .to_str()
                .is_none_or(|s| s.chars().any(char::is_control))
            || self.verifier_uid == u32::MAX
            || !identity(&self.audience)
            || !(1..=5000).contains(&self.timeout_ms)
            || !(1..=256).contains(&self.max_in_flight)
        {
            return Err(
                "caller_verification requires a local Unix socket, verifier uid, audience and bounded limits",
            );
        }
        match self.mode {
            Mode::Bearer if !self.proxy_spki_sha256.is_empty() => {
                return Err("caller_verification proxy pins require proxy mode");
            }
            Mode::Proxy => {
                if !consumer_mtls {
                    return Err("caller_verification proxy mode requires consumer mTLS");
                }
                self.proxy_pins()?;
            }
            _ => {}
        }
        if !(1..=provider::ROUTES.len()).contains(&self.policy.len()) {
            return Err("caller_verification requires explicit route policies");
        }
        if self.uses_oidc() && !distinct(&self.oidc_routes, provider::ROUTES.len(), valid_route) {
            return Err("caller_verification needs distinct, known OIDC routes");
        }
        let mut routes: BTreeSet<_> = self.oidc_routes.iter().collect();
        // A catalog namespace has exactly one meaning even across routes.
        // A delegated user and a service with the same subject cannot alias.
        let mut namespaces = BTreeMap::new();
        let mut register = |issuer, role| {
            issuer != oidc_issuer
                && namespaces
                    .insert(issuer, role)
                    .is_none_or(|known| known == role)
        };
        for p in &self.policy {
            if !distinct(&p.routes, provider::ROUTES.len(), valid_route)
                || !p.routes.iter().all(|r| routes.insert(r))
            {
                return Err("caller_verification needs distinct, known routes");
            }
            if !(1..=64).contains(&p.mechanism.len())
                || !p
                    .mechanism
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
                || !distinct(&p.issuers, MAX_CALLER_ISSUER_NAMESPACES, identity)
                || !scopes(&p.scopes)
                || p.user_issuer.is_some() != (p.kind == Kind::Delegated)
            {
                return Err(
                    "caller_verification needs a mechanism, explicit issuers and scopes, and a user_issuer only for delegation",
                );
            }
            let actor_kind = p.actor_kind();
            if !p
                .issuers
                .iter()
                .all(|issuer| register(issuer, (actor_kind, &p.mechanism)))
                || p.user_issuer.as_ref().is_some_and(|issuer| {
                    !identity(issuer) || !register(issuer, (Kind::Delegated, &p.mechanism))
                })
            {
                return Err(
                    "caller_verification requires separate issuer namespaces for each identity provider and role",
                );
            }
        }
        // Apply the same bounds to the combined owner policy during offline
        // preflight. Owners also validate the exact originating route.
        let oidc = usize::from(self.uses_oidc());
        let actors = self
            .policy
            .iter()
            .flat_map(Policy::actor_namespaces)
            .collect::<BTreeSet<_>>();
        let principals = self
            .policy
            .iter()
            .flat_map(Policy::principal_namespaces)
            .collect::<BTreeSet<_>>();
        let permissions = self
            .policy
            .iter()
            .flat_map(|p| &p.scopes)
            .collect::<BTreeSet<_>>();
        if actors.len() + oidc > MAX_CALLER_ISSUER_NAMESPACES
            || principals.len() + oidc > MAX_CALLER_ISSUER_NAMESPACES
            || permissions.len() > MAX_CALLER_PERMISSIONS
        {
            return Err("caller_verification exceeds the combined owner policy limits");
        }
        Ok(())
    }

    /// A catalog record may name only an identity this deployment accepts.
    /// There is no enrollment or membership mutation during authentication.
    pub(crate) fn principal_namespace(&self, issuer: &str, subject: &str) -> Option<String> {
        if !identity(subject) {
            return None;
        }
        self.policy.iter().find_map(|p| {
            let admitted = match p.kind {
                Kind::Delegated => p.user_issuer.as_deref() == Some(issuer),
                Kind::Service => issuer == subject && p.issuers.iter().any(|i| i == issuer),
                Kind::Staff => p.issuers.iter().any(|i| i == issuer),
            };
            admitted.then(|| namespace(p.kind, &p.mechanism, issuer))
        })
    }
}

/// Distinct catalog keys even when two relays share a catalog and select
/// different mechanisms or roles for the same upstream issuer. A mechanism
/// cannot contain a colon, so the original issuer remains unambiguous.
pub(crate) const NAMESPACE_PREFIX: &str = "urn:agentuplink:caller:v1:";

fn namespace(kind: Kind, mechanism: &str, issuer: &str) -> String {
    let role = match kind {
        Kind::Service => "service",
        Kind::Delegated => "user",
        Kind::Staff => "staff",
    };
    format!("{NAMESPACE_PREFIX}{role}:{mechanism}:{issuer}")
}

/// Fixed internal outcomes. Never include raw protocol or I/O errors, even
/// when an untrusted reply contains caller data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Refusal {
    InvalidInput,
    UntrustedProxy,
    #[cfg(unix)]
    UntrustedVerifier,
    Capacity,
    Unavailable,
    #[cfg(unix)]
    Rejected,
    InvalidReply,
    Identity,
    Expired,
    Scope,
}

struct Verifier {
    config: VerifierConfig,
    slots: Semaphore,
}

struct VerificationTarget<'a> {
    route: &'a str,
    operation: &'a str,
    is_upgrade: bool,
    original_path: Option<&'a str>,
}

struct Verified {
    kind: Kind,
    mechanism: String,
    actor: protocol::Actor,
    user: Option<protocol::User>,
    scopes: BTreeSet<String>,
    expires_at: DateTime<Utc>,
}

impl Verifier {
    fn new(config: VerifierConfig) -> Self {
        Self {
            slots: Semaphore::new(config.max_in_flight),
            config,
        }
    }

    async fn verify(
        &self,
        target: VerificationTarget<'_>,
        credential: &str,
        user_context: Option<&str>,
        transport: Option<&VerifiedTransportIdentity>,
    ) -> Result<Verified, Refusal> {
        let VerificationTarget {
            route,
            operation,
            is_upgrade,
            original_path,
        } = target;
        let config = &self.config;
        let policy = config
            .policy
            .iter()
            .find(|p| p.routes.iter().any(|r| r == route))
            .ok_or(Refusal::InvalidInput)?;
        if !opaque(credential)
            || user_context.is_some() != (policy.kind == Kind::Delegated)
            || user_context.is_some_and(|value| !opaque(value))
        {
            return Err(Refusal::InvalidInput);
        }
        if !policy.scopes.iter().any(|s| s == operation) {
            return Err(Refusal::Scope);
        }
        let proxy = if config.mode == Mode::Proxy {
            let peer = transport.ok_or(Refusal::UntrustedProxy)?;
            let pin = SpkiSha256::from_bytes(peer.spki_sha256).to_hex();
            let now = Utc::now().timestamp();
            if !config.proxy_spki_sha256.contains(&pin)
                || !(peer.certificate_not_before.timestamp()
                    ..peer.certificate_expires_at.timestamp())
                    .contains(&now)
            {
                return Err(Refusal::UntrustedProxy);
            }
            Some((pin, peer.certificate_expires_at.timestamp()))
        } else {
            None
        };
        let request = Request {
            version: 1,
            request_id: Uuid::new_v4(),
            route,
            operation,
            is_upgrade,
            path: original_path,
            mode: config.mode,
            kind: policy.kind,
            mechanism: &policy.mechanism,
            audience: &config.audience,
            credential,
            user_context,
            proxy_spki_sha256: proxy.as_ref().map(|(pin, _)| pin.as_str()),
        };
        let _permit = self.slots.try_acquire().map_err(|_| Refusal::Capacity)?;
        let reply = tokio::time::timeout(
            Duration::from_millis(config.timeout_ms),
            exchange(config, &request),
        )
        .await
        .map_err(|_| Refusal::Unavailable)??;
        policy.check(
            &request,
            reply,
            proxy.as_ref().map(|(_, expiry)| *expiry),
            Utc::now(),
        )
    }
}

async fn exchange(config: &VerifierConfig, request: &Request<'_>) -> Result<Reply, Refusal> {
    #[cfg(unix)]
    {
        socket::exchange(&config.socket, config.verifier_uid, request).await
    }
    #[cfg(not(unix))]
    {
        let _ = (config, request);
        Err(Refusal::Unavailable)
    }
}

fn opaque(value: &str) -> bool {
    (1..=MAX_CALLER_CREDENTIAL_BYTES).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b',' | b'"' | b'\\'))
}

impl Policy {
    fn actor_kind(&self) -> Kind {
        if self.kind == Kind::Staff {
            Kind::Staff
        } else {
            Kind::Service
        }
    }

    fn actor_namespaces(&self) -> impl Iterator<Item = String> + '_ {
        self.issuers
            .iter()
            .map(|issuer| namespace(self.actor_kind(), &self.mechanism, issuer))
    }

    fn principal_namespaces(&self) -> Vec<String> {
        if let Some(issuer) = &self.user_issuer {
            vec![namespace(Kind::Delegated, &self.mechanism, issuer)]
        } else {
            self.actor_namespaces().collect()
        }
    }

    fn check(
        &self,
        request: &Request<'_>,
        reply: Reply,
        proxy_expiry: Option<i64>,
        now: DateTime<Utc>,
    ) -> Result<Verified, Refusal> {
        if reply.version != 1
            || reply.request_id != request.request_id
            || !reply.accepted
            || reply.mode != request.mode
            || reply.mechanism != self.mechanism
            || reply.audience != request.audience
        {
            return Err(Refusal::InvalidReply);
        }
        let Reply {
            actor,
            user,
            mechanism,
            ..
        } = reply;
        if !self.issuers.contains(&actor.issuer)
            || !identity(&actor.subject)
            || (self.kind != Kind::Staff && actor.subject != actor.issuer)
            || !scopes(&actor.scopes)
        {
            return Err(Refusal::Identity);
        }
        let now = now.timestamp();
        if !(actor.not_before..actor.expires_at).contains(&now)
            || actor.expires_at.saturating_sub(actor.not_before) > 3600
        {
            return Err(Refusal::Expired);
        }
        let mut expiry = proxy_expiry.unwrap_or(i64::MAX).min(actor.expires_at);
        let mut effective: BTreeSet<_> = self
            .scopes
            .iter()
            .filter(|s| actor.scopes.contains(s))
            .cloned()
            .collect();
        match (&user, &self.user_issuer) {
            (Some(user), Some(issuer)) if self.kind == Kind::Delegated => {
                if user.issuer != *issuer
                    || !identity(&user.subject)
                    || user.audience != request.audience
                    || user.delegated_by != actor.issuer
                    || !scopes(&user.scopes)
                {
                    return Err(Refusal::Identity);
                }
                if !(user.not_before..user.expires_at).contains(&now) {
                    return Err(Refusal::Expired);
                }
                expiry = expiry.min(user.expires_at);
                effective.retain(|s| user.scopes.contains(s));
            }
            (None, None) if self.kind != Kind::Delegated => {}
            _ => return Err(Refusal::Identity),
        }
        if !effective.contains(request.operation) {
            return Err(Refusal::Scope);
        }
        if expiry <= now {
            return Err(Refusal::Expired);
        }
        Ok(Verified {
            kind: self.kind,
            mechanism,
            actor,
            user,
            scopes: effective,
            expires_at: DateTime::from_timestamp(expiry, 0).ok_or(Refusal::Expired)?,
        })
    }
}

#[cfg(all(test, unix))]
mod tests;
