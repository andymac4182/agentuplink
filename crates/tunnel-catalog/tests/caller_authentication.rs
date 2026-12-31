//! Host-provided identity must pass the same catalog checks as OIDC.
use chrono::{Duration, Utc};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use tunnel_catalog::{
    CallerAuthenticator, CallerVerifier, Catalog, CatalogFixture, MembershipRecord, MembershipRole,
    MemoryCatalog, OidcError, PrincipalIdentity, RequestCredentials, TenantRecord, UserRecord,
    VerifiedCaller,
};
use uuid::Uuid;

const ISSUER: &str = "https://example.org/service";
const AUDIENCE: &str = "echo";

fn service() -> VerifiedCaller {
    VerifiedCaller::new(
        "batch",
        ["echo:invoke".to_owned()],
        Utc::now() + Duration::minutes(1),
    )
}

struct Provider(Arc<AtomicBool>);

impl CallerAuthenticator for Provider {
    fn verify(&self, token: &str, issuer: &str, audience: &str) -> Option<VerifiedCaller> {
        if self.0.load(Ordering::Relaxed) || issuer != ISSUER || audience != AUDIENCE {
            return None;
        }
        match token {
            "service" => Some(service()),
            "delegated" => Some(service().on_behalf_of("one")),
            "other" => Some(service().on_behalf_of("two")),
            "expired" => Some(VerifiedCaller::new(
                "batch",
                [],
                Utc::now() - Duration::minutes(1),
            )),
            "bad-scope" => Some(VerifiedCaller::new(
                "batch",
                ["read write".to_owned()],
                Utc::now() + Duration::minutes(1),
            )),
            _ => None,
        }
    }
}

#[tokio::test]
async fn only_registered_pair_resolves_and_scope_tenant_and_revocation_are_enforced() {
    let revoked = Arc::new(AtomicBool::new(false));
    let verifier =
        CallerVerifier::from_authenticator(ISSUER, AUDIENCE, Provider(revoked.clone())).unwrap();
    let catalog = MemoryCatalog::new();
    let tenant_id = Uuid::new_v4();
    let user_id = Uuid::new_v4();
    let subject = service().on_behalf_of("one").catalog_subject().unwrap();
    assert_ne!(subject, service().catalog_subject().unwrap());
    assert!(
        VerifiedCaller::new(subject.clone(), [], Utc::now())
            .catalog_subject()
            .is_err()
    );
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
                subject,
                user_id,
            }],
            memberships: vec![MembershipRecord {
                tenant_id,
                user_id,
                role: MembershipRole::Member,
                active: true,
            }],
            ..Default::default()
        })
        .await
        .unwrap();
    let auth = "Bearer delegated";
    let access = verifier
        .authenticate_for_scope(&catalog, auth, Some(tenant_id), "echo:invoke")
        .await
        .unwrap();
    assert_eq!(access.consumer.principal_id, user_id);
    assert!(matches!(
        verifier
            .authenticate_for_scope(&catalog, auth, Some(tenant_id), "devices:read")
            .await,
        Err(OidcError::InsufficientScope)
    ));
    assert!(
        verifier
            .authenticate_for_scope(&catalog, auth, Some(Uuid::new_v4()), "echo:invoke")
            .await
            .is_err()
    );
    for credential in ["Bearer other", "Bearer service"] {
        assert!(matches!(
            verifier
                .authenticate_for_scope(&catalog, credential, None, "echo:invoke")
                .await,
            Err(OidcError::UnknownConsumer)
        ));
    }
    for credential in [
        "Bearer expired",
        "Bearer bad-scope",
        "Bearer unknown",
        "Bearer delegated,service",
        "Bearer delegated service",
        "Basic delegated",
    ] {
        assert!(verifier.identify(credential).is_err());
    }
    for (issuer, audience) in [("wrong", AUDIENCE), (ISSUER, "wrong")] {
        assert!(
            CallerVerifier::from_authenticator(issuer, audience, Provider(revoked.clone()))
                .unwrap()
                .identify(auth)
                .is_err()
        );
    }
    revoked.store(true, Ordering::Relaxed);
    assert!(verifier.identify(auth).is_err());
}

#[tokio::test]
async fn request_handle_requires_its_provider_and_original_future() {
    let (credentials, verifier) = RequestCredentials::new(ISSUER, AUDIENCE).unwrap();
    let (_, foreign) = RequestCredentials::new(ISSUER, AUDIENCE).unwrap();
    let used = credentials
        .dispatch(service(), |value| async {
            tokio::task::yield_now().await;
            assert_eq!(verifier.identify(&value).unwrap().subject, "batch");
            assert!(foreign.identify(&value).is_err());
            let separate = verifier.clone();
            let copy = value.clone();
            assert!(
                tokio::spawn(async move { separate.identify(&copy).is_err() })
                    .await
                    .unwrap()
            );
            value
        })
        .await
        .unwrap();
    assert!(verifier.identify(&used).is_err());
    credentials
        .dispatch(service(), |_| async {
            assert!(verifier.identify(&used).is_err())
        })
        .await
        .unwrap();
    let mut captured = None;
    let mut request = Box::pin(credentials.dispatch(service(), |value| {
        captured = Some(value);
        std::future::pending::<()>()
    }));
    assert!(
        std::future::poll_fn(|cx| std::task::Poll::Ready(request.as_mut().poll(cx).is_pending()))
            .await
    );
    drop(request);
    assert!(verifier.identify(&captured.unwrap()).is_err());
}
