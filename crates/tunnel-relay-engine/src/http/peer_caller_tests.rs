//! A second verifier on the public ingress, a private HTTP/3 owner, and an
//! ordinary device session. No verifier at the owner receives a credential.

use super::*;
use tunnel_catalog::{
    CallerAuth, CallerAuthLimits, CallerAuthPolicy, CallerCredentialRules, CallerIdentityProvider,
    CallerKind, CallerPrincipal, CallerRoute, CallerVerificationError, CallerVerificationFuture,
    CallerVerificationRequest, CredentialRequirement, DelegationPolicy, PrincipalIdentity,
    VerifiedCallerContext as VerifiedCaller,
};

const ACTOR: &str = "urn:test:service:work";
const PERSON: &str = "urn:test:user:people";
const SERVICE_PROOF: &str = "synthetic-service-canary";
const USER_PROOF: &str = "synthetic-context-canary";

#[derive(Default)]
struct Provider(AtomicUsize);

impl CallerIdentityProvider for Provider {
    fn verify<'a>(
        &'a self,
        request: CallerVerificationRequest<'a>,
    ) -> CallerVerificationFuture<'a> {
        Box::pin(async move {
            self.0.fetch_add(1, Ordering::SeqCst);
            if request.credentials.authorization != Some("Bearer synthetic-service-canary")
                || request.credentials.user_context != Some(USER_PROOF)
            {
                return Err(CallerVerificationError::InvalidCredential);
            }
            VerifiedCaller::new(
                CallerPrincipal::new(CallerKind::Service, ACTOR, "adapter").unwrap(),
                Some(CallerPrincipal::new(CallerKind::User, PERSON, SUBJECT).unwrap()),
                [request.context.operation.to_owned()].into(),
                Utc::now() + ChronoDuration::minutes(2),
            )
            .map_err(|_| CallerVerificationError::Rejected)
        })
    }
}

fn policies(provider: Arc<Provider>, issuer: &str) -> Arc<CallerAuth> {
    let public = CallerAuthPolicy::provider(provider)
        .with_single_use_credentials()
        .with_credentials(CallerCredentialRules {
            authorization: CredentialRequirement::Required,
            user_context: CredentialRequirement::Required,
        })
        .with_actor_kinds([CallerKind::Service].into())
        .with_actor_issuer_namespaces([issuer.to_owned()])
        .with_principal_issuer_namespaces([PERSON.to_owned()])
        .with_delegation(DelegationPolicy::Required);
    let peer = CallerAuthPolicy::trusted_context_only([CallerKind::Service].into())
        .with_delegation(DelegationPolicy::Required);
    Arc::new(
        CallerAuth::deny_by_default(CallerAuthLimits::default())
            .unwrap()
            .with_route_policy(CallerRoute::HttpForward, public.clone())
            .unwrap()
            .with_route_policy(CallerRoute::Streaming, public)
            .unwrap()
            .with_route_policy(CallerRoute::PeerForwarded, peer)
            .unwrap(),
    )
}

fn assert_private(bytes: &[u8]) {
    for credential in [SERVICE_PROOF, USER_PROOF] {
        assert!(
            !bytes
                .windows(credential.len())
                .any(|part| part == credential.as_bytes())
        );
    }
}

pub(in super::super) fn check_envelope(request: &InboundPeerRequest) {
    let envelope = request.envelope();
    assert_private(&envelope.encode().unwrap());
    assert!(!request.request().headers().contains_key("authorization"));
    assert!(!request.request().headers().contains_key("user-context"));
    let tunnel_cluster::envelope::InternalRequest::ConsumerStreams(stream) = &envelope.request
    else {
        panic!("expected a consumer stream");
    };
    let caller = &stream.caller.verified_caller;
    assert_eq!(caller.actor.issuer_namespace, ACTOR);
    assert_eq!(caller.actor.kind, CallerKind::Service);
    assert_eq!(caller.actor.subject, "adapter");
    assert_eq!(
        caller.delegated_user.as_ref().unwrap().issuer_namespace,
        PERSON
    );
    assert_eq!(caller.delegated_user.as_ref().unwrap().subject, SUBJECT);
    assert_eq!(
        stream.is_upgrade,
        stream.public_route == CallerRoute::Streaming
    );
}

async fn fixture(owner_issuer: &str) -> (ProxyIngress, Arc<Provider>, Arc<Provider>) {
    let ingress = Arc::new(Provider::default());
    let owner = Arc::new(Provider::default());
    let mut proxy = ProxyIngress::with_exports(
        "delegated-peer",
        Duration::from_secs(5),
        1,
        crate::RelayLimits::default(),
        None,
        proxy_exports(),
        OwnerAnswers::CallerPolicies {
            ingress: policies(ingress.clone(), ACTOR),
            owner: policies(owner.clone(), owner_issuer),
        },
    )
    .await;
    proxy
        .seed(CatalogFixture {
            identities: vec![PrincipalIdentity {
                issuer: PERSON.to_owned(),
                subject: SUBJECT.to_owned(),
                user_id: user_id(),
            }],
            ..CatalogFixture::default()
        })
        .await;
    proxy.relays.token = SERVICE_PROOF.to_owned();
    proxy.slots.clear();
    (proxy, ingress, owner)
}

async fn call(proxy: &ProxyIngress) -> TcpStream {
    proxy
        .send_to(
            "/delegated",
            &format!("Connection: close\r\nUser-Context: {USER_PROOF}"),
            &selector(),
            0,
        )
        .await
}

#[tokio::test]
async fn delegated_http_and_upgrade_reach_the_owner_without_redeeming_twice() {
    use tunnel_protocol::open_refusal::EXPORT_NOT_ALLOWLISTED;
    let (mut proxy, ingress, owner) = fixture(ACTOR).await;
    let socket = call(&proxy).await;
    let open = proxy.offer("delegated-read").await;
    assert_private(format!("{:?}", open.metadata).as_bytes());
    let (ack, bytes) = timeout(BUDGET, proxy.receive_request(&open))
        .await
        .expect("request at exit");
    assert_private(&bytes);
    proxy.answer_read(&open, ack).await;
    assert_eq!(
        read(socket).await,
        (200, serde_json::json!({"survived":true}))
    );
    assert_eq!(ingress.0.load(Ordering::SeqCst), 1);

    let ws = proxy
        .relays
        .echo_stream_with_context(Some(USER_PROOF))
        .await;
    let open = proxy.relays.next_open().await;
    assert_private(format!("{:?}", open.metadata).as_bytes());
    proxy.relays.refuse(&open, EXPORT_NOT_ALLOWLISTED).await;
    assert_eq!(
        close_of(ws).await,
        Some((1011, "DEVICE_REJECTED".to_owned()))
    );
    assert_eq!(ingress.0.load(Ordering::SeqCst), 2);
    proxy
        .relays
        .fixture
        .catalog
        .revoke_grant(
            tenant_id(),
            user_id(),
            device_id(),
            proxy_service_id(),
            Utc::now(),
        )
        .await
        .unwrap();
    let (status, _) = read(call(&proxy).await).await;
    assert!(matches!(status, 403 | 404));
    assert_eq!(proxy.relays.more_opens(), 0);
    assert_eq!(owner.0.load(Ordering::SeqCst), 0);
    proxy.relays.shutdown().await;
}

#[tokio::test]
async fn a_stricter_owner_rechecks_the_original_route_before_dispatch() {
    let (mut proxy, ingress, owner) = fixture("urn:test:service:other").await;
    let (status, body) = read(call(&proxy).await).await;
    assert!(matches!(status, 401 | 403 | 404), "{status} {body}");
    assert_eq!(body["execution"], "not_dispatched");
    assert_eq!(proxy.relays.more_opens(), 0);
    assert_eq!(ingress.0.load(Ordering::SeqCst), 1);
    assert_eq!(owner.0.load(Ordering::SeqCst), 0);
    proxy.relays.shutdown().await;
}
