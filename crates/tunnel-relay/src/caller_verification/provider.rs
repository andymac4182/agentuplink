//! Bind the local protocol to the same caller policies as embedded providers.

use super::*;
use crate::{ServeConfig, startup::StartupError};
use tunnel_catalog::{
    CallerAuth, CallerAuthLimits, CallerAuthPolicy, CallerCredentialRules, CallerIdentityProvider,
    CallerKind, CallerPrincipal, CallerRoute, CallerVerificationError, CallerVerificationFuture,
    CallerVerificationRequest, CredentialRequirement, DelegationPolicy, UpgradeRequirement,
    VerifiedCallerContext as VerifiedCaller,
};

pub(super) const ROUTES: [(&str, CallerRoute); 7] = [
    ("discovery", CallerRoute::Discovery),
    ("unary", CallerRoute::Unary),
    ("streaming", CallerRoute::Streaming),
    ("websocket_upgrade", CallerRoute::WebSocketUpgrade),
    ("files", CallerRoute::Files),
    ("http_forward", CallerRoute::HttpForward),
    ("exit_group", CallerRoute::ExitGroup),
];

pub(super) fn route(name: &str) -> Option<CallerRoute> {
    ROUTES
        .iter()
        .find(|(key, _)| *key == name)
        .map(|(_, route)| *route)
}

fn add_route(
    auth: CallerAuth,
    name: &str,
    policy: &CallerAuthPolicy,
) -> Result<CallerAuth, StartupError> {
    let route = route(name).ok_or("unknown caller route")?;
    let upgrade = match route {
        CallerRoute::Streaming | CallerRoute::WebSocketUpgrade => UpgradeRequirement::Required,
        CallerRoute::Discovery | CallerRoute::Unary => UpgradeRequirement::Forbidden,
        _ => UpgradeRequirement::Any,
    };
    Ok(auth.with_route_policy(route, policy.clone().with_upgrade_requirement(upgrade))?)
}

/// Construct the caller policy for stock or embedded startup. A verifier-only
/// profile neither loads OIDC keys nor starts an OIDC refresh task.
///
/// # Errors
/// Invalid policy, or a configured OIDC provider that cannot be initialized.
pub async fn caller_auth(config: &ServeConfig) -> Result<Arc<CallerAuth>, StartupError> {
    config.validate()?;
    let Some(verification) = &config.caller_verification else {
        let oidc = crate::startup::oidc_verifier(config).await?;
        return Ok(Arc::new(CallerAuth::oidc(oidc)?));
    };
    let limits = CallerAuthLimits::new(
        verification.max_in_flight,
        Duration::from_millis(verification.timeout_ms),
    )?;
    let mut auth = CallerAuth::deny_by_default(limits)?;
    let mut actors = BTreeSet::new();
    let mut actor_namespaces = BTreeSet::new();
    let mut principal_namespaces = BTreeSet::new();
    let mut allowed_scopes = BTreeSet::new();
    if verification.uses_oidc() {
        let oidc = crate::startup::oidc_verifier(config).await?;
        let required = oidc.config().required_scopes.clone();
        let issuer = oidc.config().issuer.clone();
        let policy = CallerAuthPolicy::provider(oidc)
            .with_required_permissions(required)
            .with_actor_issuer_namespaces([issuer.clone()])
            .with_principal_issuer_namespaces([issuer.clone()]);
        for name in &verification.oidc_routes {
            auth = add_route(auth, name, &policy)?;
        }
        actors.insert(CallerKind::User);
        actor_namespaces.insert(issuer.clone());
        principal_namespaces.insert(issuer);
    }
    let verifier = Arc::new(Verifier::new(verification.clone()));
    let mut delegated = false;
    let mut direct = verification.uses_oidc();
    for p in &verification.policy {
        let actor = actor_kind(p.kind);
        actors.insert(actor);
        actor_namespaces.extend(p.actor_namespaces());
        principal_namespaces.extend(p.principal_namespaces());
        allowed_scopes.extend(p.scopes.iter().cloned());
        let mut policy = CallerAuthPolicy::provider(verifier.clone())
            .with_single_use_credentials()
            .with_actor_kinds(BTreeSet::from([actor]))
            .with_actor_issuer_namespaces(p.actor_namespaces())
            .with_principal_issuer_namespaces(p.principal_namespaces())
            .with_permission_ceiling(p.scopes.iter().cloned());
        if p.kind == Kind::Delegated {
            delegated = true;
            policy = policy
                .with_delegation(DelegationPolicy::Required)
                .with_credentials(CallerCredentialRules {
                    authorization: CredentialRequirement::Required,
                    user_context: CredentialRequirement::Required,
                });
        } else {
            direct = true;
        }
        for name in &p.routes {
            auth = add_route(auth, name, &policy)?;
        }
    }
    // Only verified private peer context can enter this route. Each owner
    // must also enforce the original route policy and resolve the current
    // grant for the exact issuer, subject, tenant, device and service.
    let delegation = match (delegated, direct) {
        (true, false) => DelegationPolicy::Required,
        (true, true) => DelegationPolicy::Optional,
        (false, _) => DelegationPolicy::Forbidden,
    };
    let mut peer = CallerAuthPolicy::trusted_context_only(actors)
        .with_delegation(delegation)
        .with_actor_issuer_namespaces(actor_namespaces)
        .with_principal_issuer_namespaces(principal_namespaces);
    // OIDC scopes come from the verified token. Mixed listeners enforce
    // each external ceiling on its original route at both ingress and owner.
    if !verification.uses_oidc() {
        peer = peer.with_permission_ceiling(allowed_scopes);
    }
    auth = auth.with_route_policy(CallerRoute::PeerForwarded, peer)?;
    Ok(Arc::new(auth))
}

fn actor_kind(kind: Kind) -> CallerKind {
    match kind {
        Kind::Service | Kind::Delegated => CallerKind::Service,
        Kind::Staff => CallerKind::Staff,
    }
}

impl CallerIdentityProvider for Verifier {
    fn verify<'a>(
        &'a self,
        request: CallerVerificationRequest<'a>,
    ) -> CallerVerificationFuture<'a> {
        Box::pin(async move {
            let context = request.context;
            let (route, _) = ROUTES
                .iter()
                .find(|(_, route)| *route == context.route)
                .ok_or(CallerVerificationError::Rejected)?;
            let credential = request
                .credentials
                .authorization
                .ok_or(CallerVerificationError::MissingCredential)?
                .split_once(' ')
                .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("Bearer"))
                .map(|(_, value)| value)
                .ok_or(CallerVerificationError::InvalidCredential)?;
            let verified = self
                .verify(
                    VerificationTarget {
                        route,
                        operation: context.operation,
                        is_upgrade: context.is_upgrade,
                        original_path: context.original_path,
                    },
                    credential,
                    request.credentials.user_context,
                    context.transport_identity.as_ref(),
                )
                .await
                .map_err(|reason| {
                    tracing::debug!(?reason, route, "caller verifier refused");
                    match reason {
                        Refusal::Expired => CallerVerificationError::Expired,
                        Refusal::Scope => CallerVerificationError::InsufficientPermission,
                        Refusal::InvalidInput => CallerVerificationError::InvalidCredential,
                        Refusal::UntrustedProxy | Refusal::Identity => {
                            CallerVerificationError::Rejected
                        }
                        #[cfg(unix)]
                        Refusal::Rejected => CallerVerificationError::Rejected,
                        #[cfg(unix)]
                        Refusal::UntrustedVerifier => CallerVerificationError::Unavailable,
                        Refusal::Capacity | Refusal::Unavailable | Refusal::InvalidReply => {
                            CallerVerificationError::Unavailable
                        }
                    }
                })?;
            let actor_role = if verified.kind == Kind::Staff {
                Kind::Staff
            } else {
                Kind::Service
            };
            let actor = CallerPrincipal::new(
                actor_kind(actor_role),
                namespace(actor_role, &verified.mechanism, &verified.actor.issuer),
                verified.actor.subject,
            )
            .map_err(|_| CallerVerificationError::Rejected)?;
            let delegated_user = verified
                .user
                .map(|user| {
                    CallerPrincipal::new(
                        CallerKind::User,
                        namespace(Kind::Delegated, &verified.mechanism, &user.issuer),
                        user.subject,
                    )
                })
                .transpose()
                .map_err(|_| CallerVerificationError::Rejected)?;
            let caller =
                VerifiedCaller::new(actor, delegated_user, verified.scopes, verified.expires_at)
                    .map_err(|_| CallerVerificationError::Rejected)?;
            // Stable actor key for audit correlation across calls by different
            // delegated users. No raw actor, user or credential in diagnostics.
            tracing::debug!(
                actor_key = %format_args!("{:032x}", u128::from_be_bytes(caller.actor_key())),
                actor_kind = ?caller.actor.kind,
                delegated = caller.delegated_user.is_some(),
                route,
                "caller verified before catalog authorization",
            );
            Ok(caller)
        })
    }
}
