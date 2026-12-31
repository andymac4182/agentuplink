//! Provider-neutral public caller verification and catalog binding.
//!
//! Verifiers return immutable, provider-qualified identity context.  Tenant
//! membership and service grants remain catalog decisions and are never
//! accepted from a credential or request context.

use crate::{
    Catalog, CatalogError, OidcError, OidcVerifier, ServiceQuery, ServiceRead, ValidatedAccessToken,
};
use chrono::Utc;
use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error,
    fmt,
    future::Future,
    pin::Pin,
    sync::Arc,
    time::Duration,
};
use tokio::{sync::Semaphore, time::timeout_at};
pub use tunnel_authority_core::CallerRoute;
use tunnel_authority_core::{
    AuthenticatedConsumer, CallerKind, CallerPrincipal, VerifiedCaller, VerifiedTransportIdentity,
};
use uuid::Uuid;

/// Maximum bytes accepted for either public caller credential field.
pub const MAX_CALLER_CREDENTIAL_BYTES: usize = 8 * 1024;

/// Whether one credential field must, may, or must not be present.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CredentialRequirement {
    Forbidden,
    Optional,
    Required,
}

/// A policy's credential source is explicit.  `TrustedContextOnly` never
/// falls back to a bearer header; `ProviderCredentials` never consumes an
/// embedding extension.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallerCredentialSource {
    Deny,
    ProviderCredentials,
    TrustedContextOnly,
}

/// Whether the verified caller may carry a separately verified user.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DelegationPolicy {
    Forbidden,
    Optional,
    Required,
}

/// Whether a policy is valid on ordinary HTTP requests, an upgrade, or both.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UpgradeRequirement {
    Any,
    Forbidden,
    Required,
}

impl UpgradeRequirement {
    const fn accepts(self, is_upgrade: bool) -> bool {
        matches!(self, Self::Any) || matches!(self, Self::Required) == is_upgrade
    }
}

/// The two credential values a provider may inspect.  HTTP extraction rejects
/// duplicate header instances before building this value.
#[derive(Clone, Copy)]
pub struct CallerCredentials<'a> {
    pub authorization: Option<&'a str>,
    pub user_context: Option<&'a str>,
}

impl fmt::Debug for CallerCredentials<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CallerCredentials")
            .field("authorization", &self.authorization.map(|_| "<redacted>"))
            .field("user_context", &self.user_context.map(|_| "<redacted>"))
            .finish()
    }
}

/// Route and authenticated transport facts supplied to a provider.
#[derive(Clone, Copy, Debug)]
pub struct CallerRequestContext<'a> {
    pub route: CallerRoute,
    pub operation: &'a str,
    pub is_upgrade: bool,
    /// Original public URL path, without its query string. Present on HTTP
    /// requests so a verifier can make path-specific decisions before the
    /// relay rewrites a mounted route for its origin.
    pub original_path: Option<&'a str>,
    /// Present only when the transport layer inserted its typed result after
    /// validating the client's TLS certificate.  A missing identity is
    /// distinct from a failed certificate check.
    pub transport_identity: Option<VerifiedTransportIdentity>,
}

/// Input to one bounded provider call. `deadline` is monotonic and fixed at
/// admission; providers must not extend it or perform uncancellable work.
#[derive(Clone, Copy, Debug)]
pub struct CallerVerificationRequest<'a> {
    pub credentials: CallerCredentials<'a>,
    pub context: CallerRequestContext<'a>,
    pub deadline: tokio::time::Instant,
}

/// Cancellable provider future that may borrow the request credentials.
pub type CallerVerificationFuture<'a> =
    Pin<Box<dyn Future<Output = Result<VerifiedCaller, CallerVerificationError>> + Send + 'a>>;

/// One configured, provider-specific verification mechanism.  It must return
/// only after authenticating all credentials it consumes, and must not use a
/// credential to choose a different provider or trust endpoint.
pub trait CallerIdentityProvider: Send + Sync + 'static {
    fn verify<'a>(&'a self, request: CallerVerificationRequest<'a>)
    -> CallerVerificationFuture<'a>;

    /// Optional public metadata for discovery.  It never authorizes a call.
    fn metadata(&self) -> Option<CallerProviderMetadata> {
        None
    }
}

/// Small public metadata record for a provider-aware discovery route.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CallerProviderMetadata {
    pub authorization_server: String,
    pub scopes_supported: Vec<String>,
}

/// Safe, provider-neutral verification refusal codes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallerVerificationError {
    MissingCredential,
    DuplicateCredential,
    InvalidCredential,
    /// A credential used an algorithm outside the provider's policy.
    DisallowedAlgorithm,
    /// The credential did not select a known verification key.
    UnrecognizedKey,
    Expired,
    InsufficientPermission,
    Rejected,
    Unavailable,
}

/// Credential rules for one policy.  The provider sees only fields permitted
/// here, and a duplicate header is rejected before the provider is called.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CallerCredentialRules {
    pub authorization: CredentialRequirement,
    pub user_context: CredentialRequirement,
}

impl CallerCredentialRules {
    /// Conventional single bearer credential with no delegated context.
    #[must_use]
    pub const fn bearer_only() -> Self {
        Self {
            authorization: CredentialRequirement::Required,
            user_context: CredentialRequirement::Forbidden,
        }
    }

    /// Bearer credential and an optional opaque delegated-user credential.
    #[must_use]
    pub const fn bearer_with_optional_user_context() -> Self {
        Self {
            authorization: CredentialRequirement::Required,
            user_context: CredentialRequirement::Optional,
        }
    }
}

/// One route's exact verifier, credential source, actor policy and required
/// verifier-side permissions. Catalog grants remain a separate later check.
#[derive(Clone)]
pub struct CallerAuthPolicy {
    source: CallerCredentialSource,
    provider: Option<Arc<dyn CallerIdentityProvider>>,
    credentials: CallerCredentialRules,
    actor_kinds: BTreeSet<CallerKind>,
    delegation: DelegationPolicy,
    upgrade: UpgradeRequirement,
    required_permissions: BTreeSet<String>,
    allowed_actor_issuers: Option<BTreeSet<String>>,
    allowed_principal_issuers: Option<BTreeSet<String>>,
    permission_ceiling: Option<BTreeSet<String>>,
    single_use: bool,
}

impl fmt::Debug for CallerAuthPolicy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CallerAuthPolicy")
            .field("source", &self.source)
            .field("credentials", &self.credentials)
            .field("actor_kinds", &self.actor_kinds)
            .field("delegation", &self.delegation)
            .field("upgrade", &self.upgrade)
            .field(
                "required_permission_count",
                &self.required_permissions.len(),
            )
            .field(
                "has_actor_issuer_allowlist",
                &self.allowed_actor_issuers.is_some(),
            )
            .field(
                "has_principal_issuer_allowlist",
                &self.allowed_principal_issuers.is_some(),
            )
            .field("has_permission_ceiling", &self.permission_ceiling.is_some())
            .field("single_use", &self.single_use)
            .finish()
    }
}

impl CallerAuthPolicy {
    /// Default provider policy: one bearer verifier, a user actor and no
    /// delegated context. This is the policy used by standalone OIDC.
    #[must_use]
    pub fn provider(provider: Arc<dyn CallerIdentityProvider>) -> Self {
        Self {
            source: CallerCredentialSource::ProviderCredentials,
            provider: Some(provider),
            credentials: CallerCredentialRules::bearer_only(),
            actor_kinds: BTreeSet::from([CallerKind::User]),
            delegation: DelegationPolicy::Forbidden,
            upgrade: UpgradeRequirement::Any,
            required_permissions: BTreeSet::new(),
            allowed_actor_issuers: None,
            allowed_principal_issuers: None,
            permission_ceiling: None,
            single_use: false,
        }
    }

    /// Refuse every request governed by this policy. Used to make a route
    /// table default-deny while explicitly enabling selected routes.
    #[must_use]
    pub fn deny() -> Self {
        Self {
            source: CallerCredentialSource::Deny,
            provider: None,
            credentials: CallerCredentialRules {
                authorization: CredentialRequirement::Forbidden,
                user_context: CredentialRequirement::Forbidden,
            },
            actor_kinds: BTreeSet::new(),
            delegation: DelegationPolicy::Forbidden,
            upgrade: UpgradeRequirement::Any,
            required_permissions: BTreeSet::new(),
            allowed_actor_issuers: None,
            allowed_principal_issuers: None,
            permission_ceiling: None,
            single_use: false,
        }
    }

    /// Consume only a context extension explicitly inserted by a trusted host
    /// adapter. Public request headers are forbidden on this policy.
    #[must_use]
    pub fn trusted_context_only(actor_kinds: BTreeSet<CallerKind>) -> Self {
        Self {
            source: CallerCredentialSource::TrustedContextOnly,
            provider: None,
            credentials: CallerCredentialRules {
                authorization: CredentialRequirement::Forbidden,
                user_context: CredentialRequirement::Forbidden,
            },
            actor_kinds,
            delegation: DelegationPolicy::Forbidden,
            upgrade: UpgradeRequirement::Any,
            required_permissions: BTreeSet::new(),
            allowed_actor_issuers: None,
            allowed_principal_issuers: None,
            permission_ceiling: None,
            single_use: false,
        }
    }

    /// Redeem credentials at most once for the life of one request. Use this
    /// for verifiers that consume a one-use reference or enforce replay
    /// protection. The relay rechecks expiry and current catalog access
    /// after waiting. Reusable credentials are verified again by default.
    #[must_use]
    pub fn with_single_use_credentials(mut self) -> Self {
        self.single_use = true;
        self
    }

    /// Whether a caller waiting for admission must keep its verified result
    /// instead of presenting the credential to its provider again.
    #[must_use]
    pub fn single_use_credentials(&self) -> bool {
        self.single_use
    }

    /// Replace the credential-field requirements for this exact provider.
    #[must_use]
    pub fn with_credentials(mut self, credentials: CallerCredentialRules) -> Self {
        self.credentials = credentials;
        self
    }

    /// Set the actor kinds this route permits. Identities keep their kind
    /// after verification and peer forwarding.
    #[must_use]
    pub fn with_actor_kinds(mut self, actor_kinds: BTreeSet<CallerKind>) -> Self {
        self.actor_kinds = actor_kinds;
        self
    }

    /// Set whether the provider result may include a verified delegated user.
    #[must_use]
    pub fn with_delegation(mut self, delegation: DelegationPolicy) -> Self {
        self.delegation = delegation;
        self
    }

    /// Restrict this policy to ordinary requests, upgrades, or both.
    #[must_use]
    pub fn with_upgrade_requirement(mut self, upgrade: UpgradeRequirement) -> Self {
        self.upgrade = upgrade;
        self
    }

    /// Add provider-side effective permissions required for this route.
    #[must_use]
    pub fn with_required_permissions(
        mut self,
        required_permissions: impl IntoIterator<Item = String>,
    ) -> Self {
        self.required_permissions = required_permissions.into_iter().collect();
        self
    }

    /// Restrict which provider namespace may name the actor. This is also
    /// enforced on typed caller contexts received from a remote ingress.
    #[must_use]
    pub fn with_actor_issuer_namespaces(
        mut self,
        namespaces: impl IntoIterator<Item = String>,
    ) -> Self {
        self.allowed_actor_issuers = Some(namespaces.into_iter().collect());
        self
    }

    /// Restrict which provider namespace may name the effective catalog
    /// principal, including a separately verified delegated user.
    #[must_use]
    pub fn with_principal_issuer_namespaces(
        mut self,
        namespaces: impl IntoIterator<Item = String>,
    ) -> Self {
        self.allowed_principal_issuers = Some(namespaces.into_iter().collect());
        self
    }

    /// Bound the permissions a provider or trusted peer context may carry.
    /// Permissions outside this set reject the entire identity rather than
    /// being silently stripped.
    #[must_use]
    pub fn with_permission_ceiling(
        mut self,
        permissions: impl IntoIterator<Item = String>,
    ) -> Self {
        self.permission_ceiling = Some(permissions.into_iter().collect());
        self
    }

    /// The exact provider selected by this policy, if verification is not
    /// delegated to a trusted embedding context.
    #[must_use]
    pub fn provider_ref(&self) -> Option<&Arc<dyn CallerIdentityProvider>> {
        self.provider.as_ref()
    }
}

/// Concurrency and wall-clock limits for all providers attached to one
/// listener's `CallerAuth` value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CallerAuthLimits {
    pub max_in_flight: usize,
    pub timeout: Duration,
}

impl CallerAuthLimits {
    /// Construct limits within the hard relay admission bounds.
    pub fn new(max_in_flight: usize, timeout: Duration) -> Result<Self, CallerAuthError> {
        if !(1..=256).contains(&max_in_flight)
            || timeout.is_zero()
            || timeout > Duration::from_secs(20)
        {
            return Err(CallerAuthError::InvalidPolicy);
        }
        Ok(Self {
            max_in_flight,
            timeout,
        })
    }
}

fn validate_limits(limits: CallerAuthLimits) -> Result<(), CallerAuthError> {
    if !(1..=256).contains(&limits.max_in_flight)
        || limits.timeout.is_zero()
        || limits.timeout > Duration::from_secs(20)
    {
        return Err(CallerAuthError::InvalidPolicy);
    }
    Ok(())
}

impl Default for CallerAuthLimits {
    fn default() -> Self {
        Self {
            max_in_flight: 32,
            timeout: Duration::from_secs(2),
        }
    }
}

/// One immutable route-policy table with a nonblocking provider work bound.
#[derive(Clone)]
pub struct CallerAuth {
    default: Arc<CallerAuthPolicy>,
    routes: Arc<BTreeMap<CallerRoute, Arc<CallerAuthPolicy>>>,
    limits: CallerAuthLimits,
    permits: Arc<Semaphore>,
}

impl fmt::Debug for CallerAuth {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CallerAuth")
            .field("default", &self.default)
            .field("route_override_count", &self.routes.len())
            .field("limits", &self.limits)
            .finish()
    }
}

impl CallerAuth {
    /// Create a listener policy table. Callers may add explicit route
    /// overrides with [`CallerAuth::with_route_policy`].
    pub fn new(
        default: CallerAuthPolicy,
        limits: CallerAuthLimits,
    ) -> Result<Self, CallerAuthError> {
        validate_policy(&default)?;
        validate_limits(limits)?;
        Ok(Self {
            default: Arc::new(default),
            routes: Arc::new(BTreeMap::new()),
            limits,
            permits: Arc::new(Semaphore::new(limits.max_in_flight)),
        })
    }

    /// Construct an explicit default-deny route table. Only routes added with
    /// [`CallerAuth::with_route_policy`] can authenticate callers.
    pub fn deny_by_default(limits: CallerAuthLimits) -> Result<Self, CallerAuthError> {
        Self::new(CallerAuthPolicy::deny(), limits)
    }

    /// Build the standalone default with OIDC bearer verification.
    pub fn oidc(verifier: Arc<OidcVerifier>) -> Result<Self, CallerAuthError> {
        let issuer_namespace = verifier.config().issuer.clone();
        let required: Vec<String> = verifier.config().required_scopes.iter().cloned().collect();
        let policy = CallerAuthPolicy::provider(verifier)
            .with_required_permissions(required)
            .with_actor_issuer_namespaces([issuer_namespace.clone()])
            .with_principal_issuer_namespaces([issuer_namespace.clone()]);
        Self::new(policy, CallerAuthLimits::default())?.with_route_policy(
            CallerRoute::PeerForwarded,
            CallerAuthPolicy::trusted_context_only(BTreeSet::from([
                CallerKind::User,
                CallerKind::Service,
                CallerKind::Staff,
            ]))
            .with_delegation(DelegationPolicy::Optional)
            .with_actor_issuer_namespaces([issuer_namespace.clone()])
            .with_principal_issuer_namespaces([issuer_namespace]),
        )
    }

    /// Add one exact route override. There is no fallback to the default
    /// provider if this provider refuses or fails.
    pub fn with_route_policy(
        mut self,
        route: CallerRoute,
        policy: CallerAuthPolicy,
    ) -> Result<Self, CallerAuthError> {
        validate_policy(&policy)?;
        let mut routes = (*self.routes).clone();
        routes.insert(route, Arc::new(policy));
        self.routes = Arc::new(routes);
        Ok(self)
    }

    /// The effective immutable policy for a route.
    #[must_use]
    pub fn policy_for(&self, route: CallerRoute) -> &CallerAuthPolicy {
        self.routes.get(&route).unwrap_or(&self.default)
    }

    /// Provider metadata for discovery; this is never used as authority.
    #[must_use]
    pub fn metadata_for(&self, route: CallerRoute) -> Option<CallerProviderMetadata> {
        self.policy_for(route)
            .provider_ref()
            .and_then(|provider| provider.metadata())
    }

    /// Provider-side permissions advertised for a route.
    #[must_use]
    pub fn permissions_for(&self, route: CallerRoute) -> Vec<String> {
        self.policy_for(route)
            .required_permissions
            .iter()
            .cloned()
            .collect()
    }

    /// Verify one request under exactly one route policy. Provider futures are
    /// dropped on timeout or when the HTTP request is cancelled.
    pub async fn verify(
        &self,
        credentials: CallerCredentials<'_>,
        context: CallerRequestContext<'_>,
        trusted_context: Option<&TrustedCallerContext>,
    ) -> Result<VerifiedCaller, CallerAuthError> {
        if !valid_permission(context.operation) {
            return Err(CallerAuthError::InvalidContext);
        }
        let policy = self.policy_for(context.route);
        // A route mismatch is knowable before contacting a provider.
        // A rejected request must not spend a one-use handoff.
        if policy.source != CallerCredentialSource::Deny
            && !policy.upgrade.accepts(context.is_upgrade)
        {
            return Err(CallerAuthError::UpgradeMismatch);
        }
        let caller = match policy.source {
            CallerCredentialSource::Deny => return Err(CallerAuthError::RouteNotConfigured),
            CallerCredentialSource::TrustedContextOnly => {
                if credentials.authorization.is_some() || credentials.user_context.is_some() {
                    return Err(CallerAuthError::UnexpectedCredential);
                }
                trusted_context
                    .ok_or(CallerAuthError::MissingTrustedContext)?
                    .caller
                    .clone()
            }
            CallerCredentialSource::ProviderCredentials => {
                if trusted_context.is_some() {
                    return Err(CallerAuthError::AmbiguousCredential);
                }
                check_presence(credentials.authorization, policy.credentials.authorization)?;
                check_presence(credentials.user_context, policy.credentials.user_context)?;
                let provider = policy
                    .provider
                    .as_ref()
                    .ok_or(CallerAuthError::InvalidPolicy)?;
                let permit = Arc::clone(&self.permits)
                    .try_acquire_owned()
                    .map_err(|_| CallerAuthError::CapacityExhausted)?;
                let deadline = tokio::time::Instant::now() + self.limits.timeout;
                let request = CallerVerificationRequest {
                    credentials,
                    context,
                    deadline,
                };
                let verified = timeout_at(deadline, provider.verify(request))
                    .await
                    .map_err(|_| CallerAuthError::VerificationTimedOut)?
                    .map_err(CallerAuthError::Verification)?;
                drop(permit);
                verified
            }
        };
        caller
            .validate()
            .map_err(|_| CallerAuthError::InvalidContext)?;
        if !caller.is_live_at(Utc::now()) {
            return Err(CallerAuthError::Expired);
        }
        validate_caller_for_policy(&caller, policy)?;
        Ok(caller)
    }

    /// Resolve the verified user principal to a current catalog membership.
    /// No request or provider result can supply a tenant binding.
    pub async fn resolve(
        &self,
        catalog: &dyn Catalog,
        caller: VerifiedCaller,
        tenant_id: Option<Uuid>,
        route: CallerRoute,
    ) -> Result<AuthenticatedConsumer, CallerAuthError> {
        self.resolve_access(catalog, caller, tenant_id, None, None, Some(route))
            .await
            .map(|(access, _)| access.consumer)
    }

    /// Resolve and require a route operation permission, then let Redis or the
    /// configured catalog enforce tenant membership and grants.
    pub async fn resolve_for_scope(
        &self,
        catalog: &dyn Catalog,
        caller: VerifiedCaller,
        tenant_id: Option<Uuid>,
        route: CallerRoute,
        required_permission: &str,
    ) -> Result<ValidatedAccessToken, CallerAuthError> {
        self.resolve_access(
            catalog,
            caller,
            tenant_id,
            Some(required_permission),
            None,
            Some(route),
        )
        .await
        .map(|(access, _)| access)
    }

    /// Resolve the consumer, operation and exact service/device through one
    /// catalog operation when the provider-side permissions permit it.
    pub async fn resolve_for_service(
        &self,
        catalog: &dyn Catalog,
        caller: VerifiedCaller,
        tenant_id: Option<Uuid>,
        route: CallerRoute,
        query: ServiceQuery<'_>,
    ) -> Result<(ValidatedAccessToken, Option<ServiceRead>), CallerAuthError> {
        self.resolve_access(
            catalog,
            caller,
            tenant_id,
            Some(query.operation()),
            Some(query),
            Some(route),
        )
        .await
    }

    /// Whether the already verified result carries every provider-side
    /// permission required by a route and operation.
    #[must_use]
    pub fn holds_permissions(
        &self,
        caller: &VerifiedCaller,
        route: CallerRoute,
        operation: Option<&str>,
    ) -> bool {
        let policy = self.policy_for(route);
        policy
            .required_permissions
            .iter()
            .all(|permission| caller.effective_permissions.contains(permission))
            && operation.is_none_or(|permission| caller.effective_permissions.contains(permission))
    }

    /// Recheck an already verified peer context against the exact public
    /// route policy that admitted it. This performs no provider fallback or
    /// credential lookup; it validates role, delegation, namespaces and the
    /// configured permission ceiling before the owner repeats catalog reads.
    pub fn validate_forwarded_context(
        &self,
        caller: &VerifiedCaller,
        original_route: CallerRoute,
        operation: &str,
        is_upgrade: bool,
    ) -> Result<(), CallerAuthError> {
        if !valid_permission(operation) {
            return Err(CallerAuthError::InvalidContext);
        }
        let policy = self.policy_for(original_route);
        if policy.source == CallerCredentialSource::Deny {
            return Err(CallerAuthError::RouteNotConfigured);
        }
        if !caller.is_live_at(Utc::now()) {
            return Err(CallerAuthError::Expired);
        }
        caller
            .validate()
            .map_err(|_| CallerAuthError::InvalidContext)?;
        validate_caller_for_policy(caller, policy)?;
        if !policy.upgrade.accepts(is_upgrade) {
            return Err(CallerAuthError::UpgradeMismatch);
        }
        if !policy
            .required_permissions
            .iter()
            .all(|permission| caller.effective_permissions.contains(permission))
            || !caller.effective_permissions.contains(operation)
        {
            return Err(CallerAuthError::InsufficientPermission);
        }
        Ok(())
    }

    async fn resolve_access(
        &self,
        catalog: &dyn Catalog,
        caller: VerifiedCaller,
        tenant_id: Option<Uuid>,
        required_permission: Option<&str>,
        query: Option<ServiceQuery<'_>>,
        route: Option<CallerRoute>,
    ) -> Result<(ValidatedAccessToken, Option<ServiceRead>), CallerAuthError> {
        if required_permission.is_some_and(|permission| !valid_permission(permission)) {
            return Err(CallerAuthError::InvalidContext);
        }
        let principal = effective_principal(&caller)?;
        let scoped = required_permission
            .is_none_or(|permission| caller.effective_permissions.contains(permission))
            && route.is_none_or(|route| self.holds_permissions(&caller, route, None));
        let resolved = if let Some(query) = query.filter(|_| scoped) {
            catalog
                .resolve_consumer_for_service(
                    &principal.issuer_namespace,
                    &principal.subject,
                    tenant_id,
                    query,
                    Utc::now(),
                )
                .await
        } else {
            catalog
                .resolve_consumer(&principal.issuer_namespace, &principal.subject, tenant_id)
                .await
                .map(|value| value.map(|consumer| (consumer, None)))
        };
        let (consumer, read) = resolved
            .map_err(CallerAuthError::Catalog)?
            .ok_or(CallerAuthError::UnknownConsumer)?;
        if !caller.is_live_at(Utc::now()) {
            return Err(CallerAuthError::Expired);
        }
        if !scoped {
            return Err(CallerAuthError::InsufficientPermission);
        }
        Ok((
            ValidatedAccessToken {
                consumer,
                issuer: principal.issuer_namespace.clone(),
                subject: principal.subject.clone(),
                scopes: caller.effective_permissions.clone(),
                expires_at: caller.expires_at,
            },
            read,
        ))
    }
}

/// A host-provided verified context. It has no HTTP-header or serde
/// constructor: an embedding application must explicitly create and insert
/// this request extension after its own authentication succeeds.
#[derive(Clone)]
pub struct TrustedCallerContext {
    caller: VerifiedCaller,
}

impl fmt::Debug for TrustedCallerContext {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TrustedCallerContext")
            .field("caller", &self.caller)
            .finish()
    }
}

impl TrustedCallerContext {
    /// Accept identity only from code in the embedding host's trust boundary.
    pub fn new(caller: VerifiedCaller) -> Result<Self, CallerAuthError> {
        caller
            .validate()
            .map_err(|_| CallerAuthError::InvalidContext)?;
        if !caller.is_live_at(Utc::now()) {
            return Err(CallerAuthError::Expired);
        }
        Ok(Self { caller })
    }

    /// Return the verified context to the relay's typed admission path.
    #[must_use]
    pub fn caller(&self) -> &VerifiedCaller {
        &self.caller
    }
}

/// Provider-neutral failures. Debug and Display never contain credentials.
#[derive(Debug)]
pub enum CallerAuthError {
    InvalidPolicy,
    RouteNotConfigured,
    MissingCredential,
    UnexpectedCredential,
    AmbiguousCredential,
    MissingTrustedContext,
    InvalidContext,
    ActorNotAllowed,
    DelegationNotAllowed,
    IssuerNotAllowed,
    PermissionOutsideCeiling,
    UpgradeMismatch,
    Expired,
    InsufficientPermission,
    UnknownConsumer,
    Verification(CallerVerificationError),
    VerificationTimedOut,
    CapacityExhausted,
    Catalog(CatalogError),
}

impl fmt::Display for CallerAuthError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidPolicy => "caller authentication policy is invalid",
            Self::RouteNotConfigured => "caller route has no authentication policy",
            Self::MissingCredential | Self::MissingTrustedContext => {
                "caller credential or trusted context is missing"
            }
            Self::UnexpectedCredential => "caller credential is not permitted on this route",
            Self::AmbiguousCredential => "caller credentials are ambiguous",
            Self::InvalidContext => "verified caller context is invalid",
            Self::ActorNotAllowed
            | Self::DelegationNotAllowed
            | Self::IssuerNotAllowed
            | Self::PermissionOutsideCeiling => {
                "verified caller does not satisfy this route policy"
            }
            Self::UpgradeMismatch => "caller request does not satisfy the route upgrade policy",
            Self::Expired => "caller identity has expired",
            Self::InsufficientPermission => "caller identity lacks the required permission",
            Self::UnknownConsumer => "caller is not an active tenant member",
            Self::Verification(_) => "caller verification was refused",
            Self::VerificationTimedOut => "caller verification deadline exceeded",
            Self::CapacityExhausted => "caller verification capacity exhausted",
            Self::Catalog(_) => "caller catalog lookup failed",
        })
    }
}

impl Error for CallerAuthError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Catalog(error) => Some(error),
            _ => None,
        }
    }
}

impl From<OidcError> for CallerAuthError {
    fn from(error: OidcError) -> Self {
        match error {
            OidcError::MissingBearer => Self::MissingCredential,
            OidcError::ClaimsRejected => Self::Expired,
            OidcError::InsufficientScope => Self::InsufficientPermission,
            OidcError::UnknownConsumer => Self::UnknownConsumer,
            OidcError::Catalog(error) => Self::Catalog(error),
            OidcError::InvalidConfiguration => Self::InvalidPolicy,
            other => Self::Verification(other.into()),
        }
    }
}

impl From<OidcError> for CallerVerificationError {
    fn from(error: OidcError) -> Self {
        match error {
            OidcError::MissingBearer => Self::MissingCredential,
            OidcError::InvalidToken => Self::InvalidCredential,
            OidcError::DisallowedAlgorithm => Self::DisallowedAlgorithm,
            OidcError::MissingKeyId | OidcError::UnknownKey => Self::UnrecognizedKey,
            OidcError::ClaimsRejected => Self::Expired,
            OidcError::InsufficientScope => Self::InsufficientPermission,
            OidcError::UnknownConsumer => Self::Rejected,
            OidcError::Catalog(_) | OidcError::InvalidConfiguration => Self::Unavailable,
        }
    }
}

impl CallerIdentityProvider for OidcVerifier {
    fn verify<'a>(
        &'a self,
        request: CallerVerificationRequest<'a>,
    ) -> CallerVerificationFuture<'a> {
        Box::pin(async move {
            if request.credentials.user_context.is_some() {
                return Err(CallerVerificationError::Rejected);
            }
            let authorization = request
                .credentials
                .authorization
                .ok_or(CallerVerificationError::MissingCredential)?;
            let claims = self.identify(authorization)?;
            let actor = CallerPrincipal::new(CallerKind::User, claims.issuer, claims.subject)
                .map_err(|_| CallerVerificationError::Rejected)?;
            VerifiedCaller::new(actor, None, claims.scopes, claims.expires_at)
                .map_err(|_| CallerVerificationError::Rejected)
        })
    }

    fn metadata(&self) -> Option<CallerProviderMetadata> {
        Some(CallerProviderMetadata {
            authorization_server: self.config().issuer.clone(),
            scopes_supported: self.config().required_scopes.iter().cloned().collect(),
        })
    }
}

fn check_presence(
    value: Option<&str>,
    requirement: CredentialRequirement,
) -> Result<(), CallerAuthError> {
    if let Some(value) = value
        && (value.len() > MAX_CALLER_CREDENTIAL_BYTES || value.chars().any(char::is_control))
    {
        return Err(CallerAuthError::Verification(
            CallerVerificationError::InvalidCredential,
        ));
    }
    match (value.is_some(), requirement) {
        (false, CredentialRequirement::Required) => Err(CallerAuthError::MissingCredential),
        (true, CredentialRequirement::Forbidden) => Err(CallerAuthError::UnexpectedCredential),
        _ => Ok(()),
    }
}

fn validate_policy(policy: &CallerAuthPolicy) -> Result<(), CallerAuthError> {
    let deny_policy = policy.source == CallerCredentialSource::Deny;
    let invalid_namespace_set = |set: &Option<BTreeSet<String>>| {
        set.as_ref().is_some_and(|namespaces| {
            namespaces.is_empty()
                || namespaces.len() > tunnel_authority_core::MAX_CALLER_ISSUER_NAMESPACES
                || namespaces.iter().any(|namespace| {
                    namespace.trim().is_empty()
                        || namespace.len() > 2048
                        || namespace.chars().any(char::is_control)
                })
        })
    };
    let invalid_permission_set = |set: &Option<BTreeSet<String>>| {
        set.as_ref().is_some_and(|permissions| {
            permissions.len() > tunnel_authority_core::MAX_CALLER_PERMISSIONS
                || permissions.iter().any(|permission| {
                    permission.trim().is_empty()
                        || permission.len() > tunnel_authority_core::MAX_CALLER_PERMISSION_BYTES
                        || permission.chars().any(char::is_control)
                })
        })
    };
    if (!deny_policy && policy.actor_kinds.is_empty())
        || (policy.single_use && policy.source != CallerCredentialSource::ProviderCredentials)
        || (deny_policy && (!policy.actor_kinds.is_empty() || policy.provider.is_some()))
        || policy.required_permissions.len() > tunnel_authority_core::MAX_CALLER_PERMISSIONS
        || policy
            .required_permissions
            .iter()
            .any(|permission| !valid_permission(permission))
        || invalid_namespace_set(&policy.allowed_actor_issuers)
        || invalid_namespace_set(&policy.allowed_principal_issuers)
        || invalid_permission_set(&policy.permission_ceiling)
        || (policy.source == CallerCredentialSource::ProviderCredentials
            && policy.provider.is_none())
        || (policy.source == CallerCredentialSource::TrustedContextOnly
            && (policy.provider.is_some()
                || policy.credentials.authorization != CredentialRequirement::Forbidden
                || policy.credentials.user_context != CredentialRequirement::Forbidden))
    {
        return Err(CallerAuthError::InvalidPolicy);
    }
    Ok(())
}

fn validate_caller_for_policy(
    caller: &VerifiedCaller,
    policy: &CallerAuthPolicy,
) -> Result<(), CallerAuthError> {
    if !policy.actor_kinds.contains(&caller.actor.kind) {
        return Err(CallerAuthError::ActorNotAllowed);
    }
    if policy
        .allowed_actor_issuers
        .as_ref()
        .is_some_and(|namespaces| !namespaces.contains(&caller.actor.issuer_namespace))
    {
        return Err(CallerAuthError::IssuerNotAllowed);
    }
    if let Some(principal) = caller.catalog_principal()
        && policy
            .allowed_principal_issuers
            .as_ref()
            .is_some_and(|namespaces| !namespaces.contains(&principal.issuer_namespace))
    {
        return Err(CallerAuthError::IssuerNotAllowed);
    }
    if policy
        .permission_ceiling
        .as_ref()
        .is_some_and(|ceiling| !caller.effective_permissions.is_subset(ceiling))
    {
        return Err(CallerAuthError::PermissionOutsideCeiling);
    }
    match (policy.delegation, caller.delegated_user.is_some()) {
        (DelegationPolicy::Forbidden, true) | (DelegationPolicy::Required, false) => {
            Err(CallerAuthError::DelegationNotAllowed)
        }
        _ => Ok(()),
    }
}

fn effective_principal(caller: &VerifiedCaller) -> Result<&CallerPrincipal, CallerAuthError> {
    caller
        .catalog_principal()
        .ok_or(CallerAuthError::ActorNotAllowed)
}

fn valid_permission(permission: &str) -> bool {
    !permission.trim().is_empty()
        && permission.len() <= tunnel_authority_core::MAX_CALLER_PERMISSION_BYTES
        && !permission.chars().any(char::is_control)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        CatalogFixture, MembershipRecord, MembershipRole, MemoryCatalog, PrincipalIdentity,
        TenantRecord, UserRecord,
    };

    const ISSUER: &str = "local-synthetic://caller-auth-test";
    const SUBJECT: &str = "alice";
    const TENANT: Uuid = Uuid::from_u128(0x1100);
    const OTHER_TENANT: Uuid = Uuid::from_u128(0x2200);
    const USER: Uuid = Uuid::from_u128(0x3300);

    struct SyntheticProvider;

    impl CallerIdentityProvider for SyntheticProvider {
        fn verify<'a>(
            &'a self,
            request: CallerVerificationRequest<'a>,
        ) -> CallerVerificationFuture<'a> {
            Box::pin(async move {
                if tokio::time::Instant::now() >= request.deadline {
                    return Err(CallerVerificationError::Unavailable);
                }
                if request.credentials.user_context.is_some() {
                    return Err(CallerVerificationError::Rejected);
                }
                let authorization = request
                    .credentials
                    .authorization
                    .ok_or(CallerVerificationError::MissingCredential)?;
                let (subject, permissions, expires_at) = match authorization {
                    "Bearer synthetic:alice" => (
                        SUBJECT,
                        BTreeSet::from(["echo:invoke".to_owned()]),
                        Utc::now() + chrono::Duration::seconds(30),
                    ),
                    "Bearer synthetic:expired" => (
                        SUBJECT,
                        BTreeSet::from(["echo:invoke".to_owned()]),
                        Utc::now() - chrono::Duration::seconds(1),
                    ),
                    "Bearer synthetic:wrong-scope" => (
                        SUBJECT,
                        BTreeSet::from(["http:forward".to_owned()]),
                        Utc::now() + chrono::Duration::seconds(30),
                    ),
                    _ => return Err(CallerVerificationError::InvalidCredential),
                };
                let actor = CallerPrincipal::new(CallerKind::User, ISSUER, subject)
                    .map_err(|_| CallerVerificationError::Rejected)?;
                VerifiedCaller::new(actor, None, permissions, expires_at)
                    .map_err(|_| CallerVerificationError::Rejected)
            })
        }
    }

    fn policy() -> CallerAuthPolicy {
        CallerAuthPolicy::provider(Arc::new(SyntheticProvider))
            .with_actor_issuer_namespaces([ISSUER.to_owned()])
            .with_principal_issuer_namespaces([ISSUER.to_owned()])
            .with_required_permissions(["echo:invoke".to_owned()])
    }

    fn context(route: CallerRoute, operation: &'static str) -> CallerRequestContext<'static> {
        CallerRequestContext {
            route,
            operation,
            is_upgrade: false,
            original_path: None,
            transport_identity: None,
        }
    }

    fn credentials<'a>(
        authorization: Option<&'a str>,
        user_context: Option<&'a str>,
    ) -> CallerCredentials<'a> {
        CallerCredentials {
            authorization,
            user_context,
        }
    }

    fn fixture(active: bool) -> CatalogFixture {
        CatalogFixture {
            tenants: vec![
                TenantRecord {
                    tenant_id: TENANT,
                    display_name: "caller test tenant".to_owned(),
                    active: true,
                },
                TenantRecord {
                    tenant_id: OTHER_TENANT,
                    display_name: "other caller test tenant".to_owned(),
                    active: true,
                },
            ],
            users: vec![UserRecord {
                user_id: USER,
                display_name: "synthetic alice".to_owned(),
            }],
            identities: vec![PrincipalIdentity {
                issuer: ISSUER.to_owned(),
                subject: SUBJECT.to_owned(),
                user_id: USER,
            }],
            memberships: vec![MembershipRecord {
                tenant_id: TENANT,
                user_id: USER,
                role: MembershipRole::Member,
                active,
            }],
            ..CatalogFixture::default()
        }
    }

    async fn exercise_admission_contract(
        auth: &CallerAuth,
        valid: &str,
        expired: &str,
        wrong_scope: &str,
    ) {
        const OP: &str = "echo:invoke";
        for (route, is_upgrade) in [(CallerRoute::Unary, false), (CallerRoute::Streaming, true)] {
            let request = CallerRequestContext {
                is_upgrade,
                ..context(route, OP)
            };
            let bearer = credentials(Some(valid), None);
            assert!(matches!(
                auth.verify(credentials(None, None), request, None).await,
                Err(CallerAuthError::MissingCredential)
            ));
            assert!(matches!(
                auth.verify(
                    credentials(Some(valid), Some("asserted-user")),
                    request,
                    None
                )
                .await,
                Err(CallerAuthError::UnexpectedCredential)
            ));
            assert!(matches!(
                auth.verify(credentials(Some(expired), None), request, None)
                    .await,
                Err(CallerAuthError::Expired
                    | CallerAuthError::Verification(CallerVerificationError::Expired))
            ));
            let caller = auth
                .verify(bearer, request, None)
                .await
                .expect("valid caller");
            assert!(!format!("{caller:?}").contains(valid));
            assert!(auth.holds_permissions(&caller, route, Some(OP)));
            let trusted = TrustedCallerContext::new(caller.clone()).expect("verified context");
            assert!(matches!(
                auth.verify(bearer, request, Some(&trusted)).await,
                Err(CallerAuthError::AmbiguousCredential)
            ));
            let peer = context(CallerRoute::PeerForwarded, OP);
            assert!(matches!(
                auth.verify(bearer, peer, Some(&trusted)).await,
                Err(CallerAuthError::UnexpectedCredential)
            ));
            let forwarded = auth
                .verify(credentials(None, None), peer, Some(&trusted))
                .await
                .expect("owner receives only verified context");
            auth.validate_forwarded_context(&forwarded, route, OP, is_upgrade)
                .expect("owner rechecks original route");

            let mut records = fixture(true);
            records.identities[0] = PrincipalIdentity {
                issuer: caller.actor.issuer_namespace.clone(),
                subject: caller.actor.subject.clone(),
                user_id: USER,
            };
            let active = MemoryCatalog::new();
            active
                .seed_fixture(&records)
                .await
                .expect("active membership");
            records.memberships[0].active = false;
            let revoked = MemoryCatalog::new();
            revoked
                .seed_fixture(&records)
                .await
                .expect("revoked membership");
            for (verified, admission) in [(caller, route), (forwarded, CallerRoute::PeerForwarded)]
            {
                let access = auth
                    .resolve_for_scope(&active, verified.clone(), Some(TENANT), admission, OP)
                    .await
                    .expect("membership resolves");
                assert_eq!(access.consumer.tenant_id, TENANT);
                assert_eq!(access.consumer.principal_id, USER);
                for (catalog, tenant) in [(&active, OTHER_TENANT), (&revoked, TENANT)] {
                    assert!(matches!(
                        auth.resolve_for_scope(
                            catalog,
                            verified.clone(),
                            Some(tenant),
                            admission,
                            OP
                        )
                        .await,
                        Err(CallerAuthError::UnknownConsumer)
                    ));
                }
            }

            let limited = auth
                .verify(credentials(Some(wrong_scope), None), request, None)
                .await
                .expect("verification and authorization are separate");
            assert!(!auth.holds_permissions(&limited, route, Some(OP)));
            assert!(matches!(
                auth.validate_forwarded_context(&limited, route, OP, is_upgrade),
                Err(CallerAuthError::InsufficientPermission)
            ));
            assert!(matches!(
                auth.resolve_for_scope(&active, limited, Some(TENANT), route, OP)
                    .await,
                Err(CallerAuthError::InsufficientPermission)
            ));
        }
    }

    #[tokio::test]
    async fn synthetic_provider_keeps_catalog_tenant_scope_expiry_and_revocation_authoritative() {
        let auth = CallerAuth::deny_by_default(CallerAuthLimits::default())
            .unwrap()
            .with_route_policy(CallerRoute::Unary, policy())
            .unwrap()
            .with_route_policy(CallerRoute::Streaming, policy())
            .unwrap()
            .with_route_policy(
                CallerRoute::PeerForwarded,
                CallerAuthPolicy::trusted_context_only(BTreeSet::from([CallerKind::User]))
                    .with_actor_issuer_namespaces([ISSUER.to_owned()])
                    .with_principal_issuer_namespaces([ISSUER.to_owned()]),
            )
            .unwrap();
        exercise_admission_contract(
            &auth,
            "Bearer synthetic:alice",
            "Bearer synthetic:expired",
            "Bearer synthetic:wrong-scope",
        )
        .await;
    }

    #[tokio::test]
    async fn oidc_adapter_uses_the_same_route_and_catalog_binding_contract() {
        let (verifier, issue) = crate::oidc::timed_service_verifier();
        let auth = CallerAuth::oidc(Arc::new(verifier)).expect("valid OIDC policy");
        let now = u64::try_from(Utc::now().timestamp()).unwrap();
        let scope = "devices:read echo:invoke";
        exercise_admission_contract(
            &auth,
            &issue(scope, now + 300),
            &issue(scope, now - 300),
            &issue("devices:read", now + 300),
        )
        .await;
    }

    #[tokio::test]
    async fn a_different_upgrade_policy_does_not_redeem_the_credential() {
        struct NoRedemption;
        impl CallerIdentityProvider for NoRedemption {
            fn verify<'a>(
                &'a self,
                _: CallerVerificationRequest<'a>,
            ) -> CallerVerificationFuture<'a> {
                panic!("the route must refuse before redeeming a one-use proof")
            }
        }
        let auth = CallerAuth::new(
            CallerAuthPolicy::provider(Arc::new(NoRedemption))
                .with_single_use_credentials()
                .with_upgrade_requirement(UpgradeRequirement::Required),
            CallerAuthLimits::default(),
        )
        .unwrap();
        assert!(matches!(
            auth.verify(
                credentials(Some("Bearer single-use-reference"), None),
                context(CallerRoute::HttpForward, "http:forward"),
                None,
            )
            .await,
            Err(CallerAuthError::UpgradeMismatch)
        ));
    }

    #[tokio::test]
    async fn route_policy_rejects_ambiguity_and_owner_context_preserves_original_policy() {
        let direct = CallerAuth::deny_by_default(CallerAuthLimits::default())
            .expect("default limits are valid")
            .with_route_policy(CallerRoute::Unary, policy())
            .expect("test policy is valid");
        assert!(matches!(
            direct
                .verify(
                    credentials(Some("Bearer synthetic:alice"), Some("asserted-user")),
                    context(CallerRoute::Unary, "echo:invoke"),
                    None,
                )
                .await,
            Err(CallerAuthError::UnexpectedCredential)
        ));
        assert!(matches!(
            direct
                .verify(
                    credentials(Some("Bearer synthetic:alice"), None),
                    context(CallerRoute::Files, "files:descriptor"),
                    None,
                )
                .await,
            Err(CallerAuthError::RouteNotConfigured)
        ));

        let peer_policy = CallerAuthPolicy::trusted_context_only(BTreeSet::from([
            CallerKind::User,
            CallerKind::Service,
            CallerKind::Staff,
        ]))
        .with_actor_issuer_namespaces([ISSUER.to_owned()])
        .with_principal_issuer_namespaces([ISSUER.to_owned()])
        .with_permission_ceiling(["echo:invoke".to_owned()]);
        let auth = direct
            .with_route_policy(CallerRoute::PeerForwarded, peer_policy)
            .expect("private peer policy is valid");
        let caller = auth
            .verify(
                credentials(Some("Bearer synthetic:alice"), None),
                context(CallerRoute::Unary, "echo:invoke"),
                None,
            )
            .await
            .expect("public provider policy accepts caller");
        let trusted = TrustedCallerContext::new(caller).expect("trusted caller context");
        let forwarded = auth
            .verify(
                credentials(None, None),
                context(CallerRoute::PeerForwarded, "echo:invoke"),
                Some(&trusted),
            )
            .await
            .expect("peer context passes private route policy");
        assert!(
            auth.validate_forwarded_context(&forwarded, CallerRoute::Unary, "echo:invoke", false,)
                .is_ok()
        );
        assert!(matches!(
            auth.validate_forwarded_context(&forwarded, CallerRoute::Files, "echo:invoke", false,),
            Err(CallerAuthError::RouteNotConfigured)
        ));
        let catalog = MemoryCatalog::new();
        catalog
            .seed_fixture(&fixture(true))
            .await
            .expect("seed active owner membership");
        let owner_access = auth
            .resolve_for_scope(
                &catalog,
                forwarded,
                Some(TENANT),
                CallerRoute::PeerForwarded,
                "echo:invoke",
            )
            .await
            .expect("owner rechecks tenant membership");
        assert_eq!(owner_access.consumer.tenant_id, TENANT);
    }
}
