//! Proxy calls that wait for a full exit (task rows M6-C824 and M6-C829).
//!
//! Every call crosses the real proxy route on its own loopback socket. The
//! test itself holds the exit's request slots, and no exit is connected, so a
//! call that gets a slot finds that the exit has gone. All data is synthetic.

use std::{sync::Arc, time::Duration};

use chrono::Utc;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use rcgen::KeyPair;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    task::JoinHandle,
    time::{Instant, timeout},
};
use tunnel_catalog::{
    ApprovedJwk, Catalog, CatalogFixture, FixtureDevice, GrantSpec, MembershipRecord,
    MembershipRole, MemoryCatalog, OidcConfig, OidcKeyPublisher, OidcVerifier, PermissionSet,
    PrincipalIdentity, ServiceSpec, TenantRecord, UserRecord,
};
use uuid::Uuid;

use super::{
    HttpState, HttpStateFields, OwnerScope, ScopedAdmission, ScopedAdmissionPermit,
    exit_wait::WaitOutcome, gated_catalog::GatedCatalog,
};
use crate::{
    HttpForwardExports,
    actor::RelayHandle,
    config::{RelayLimits, RelayOptions},
};

const ISSUER: &str = "https://exit-wait-issuer.example";
const AUDIENCE: &str = "exit-wait-audience";
const KID: &str = "exit-wait";
pub(super) const SUBJECT: &str = "exit-wait-caller";
pub(super) const BUDGET: Duration = Duration::from_secs(20);

#[derive(serde::Serialize)]
struct Claims<'a> {
    iss: &'a str,
    sub: &'a str,
    aud: &'a str,
    exp: i64,
    scope: &'a str,
}

/// One relay whose exit has a few request slots, all held by the test.
pub(super) struct Stage {
    pub(super) state: HttpState,
    pub(super) handle: RelayHandle,
    pub(super) limits: RelayLimits,
    pub(super) signer: Signer,
    pub(super) gate: Arc<GatedCatalog>,
    pub(super) address: std::net::SocketAddr,
    pub(super) authorization: String,
    pub(super) catalog: Arc<MemoryCatalog>,
    pub(super) diagnostics: crate::http_forward_diagnostics::HttpForwardDiagnostics,
    pub(super) admission: Arc<Semaphore>,
    pub(super) scoped: Arc<ScopedAdmission>,
    pub(super) held: Vec<ScopedAdmissionPermit>,
    pub(super) tenant: Uuid,
    pub(super) user: Uuid,
    pub(super) device: Uuid,
    pub(super) service: Uuid,
}

pub(super) type Reply = (u16, serde_json::Value);

impl Stage {
    pub(super) async fn start(places: usize, wait: Duration) -> Self {
        Self::with_limits(RelayLimits {
            max_pending_operations: 8,
            max_pending_operations_per_owner: 2,
            max_waiting_per_exit: Some(places),
            max_exit_wait: Some(wait),
            ..RelayLimits::default()
        })
        .await
    }

    pub(super) async fn with_limits(limits: RelayLimits) -> Self {
        Self::with_auth(limits, None).await
    }

    async fn with_auth(limits: RelayLimits, auth: Option<Arc<tunnel_catalog::CallerAuth>>) -> Self {
        let [tenant, user, device, service] = std::array::from_fn(|_| Uuid::new_v4());
        let catalog = Arc::new(MemoryCatalog::new());
        seed(&catalog, SUBJECT, tenant, user, device, service).await;
        let (oidc, signer) = Signer::new();
        let authorization = signer.bearer(SUBJECT);
        let caller_auth = auth.unwrap_or_else(|| {
            Arc::new(tunnel_catalog::CallerAuth::oidc(oidc).expect("OIDC policy"))
        });
        let mut options = RelayOptions::new_with_caller_auth(Arc::clone(&caller_auth));
        options.limits = limits.clone();
        let gate = Arc::new(GatedCatalog::new(Arc::clone(&catalog)));
        let shared: tunnel_catalog::SharedCatalog = gate.clone();
        let handle = RelayHandle::spawn(options, Arc::clone(&shared));
        let admission = Arc::new(Semaphore::new(limits.max_pending_operations));
        let scoped = ScopedAdmission::for_limits(&limits, Arc::clone(&admission));
        let exports = HttpForwardExports::proxy_for_tests(60);
        let diagnostics = handle.http_forward_diagnostics().clone();
        let state = HttpState::from(HttpStateFields {
            handle: Arc::new(handle.clone()),
            catalog: Some(shared),
            caller_auth,
            limits: limits.clone(),
            admission: Arc::clone(&admission),
            scoped_admission: Arc::clone(&scoped),
            connects: Arc::default(),
            peer: None,
            consumer_upgrade_barrier: None,
            peer_admission_barrier: None,
            control_attach_barrier: None,
            http_forward: Some(Arc::new(exports)),
            device_key_proof: None,
        });
        let router = axum::Router::new()
            .fallback(super::forward::http_proxy_route)
            .with_state(state.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        tokio::spawn(async move {
            axum::serve(listener, router.into_make_service())
                .await
                .expect("proxy route");
        });
        let scope = OwnerScope::new(tenant, device);
        let mut held = Vec::new();
        for _ in 0..limits.max_pending_operations_per_owner {
            held.push(
                scoped
                    .try_acquire(scope, Uuid::nil())
                    .await
                    .expect("a free slot"),
            );
        }
        Self {
            state,
            handle,
            limits,
            signer,
            gate,
            address,
            authorization,
            catalog,
            diagnostics,
            admission,
            scoped,
            held,
            tenant,
            user,
            device,
            service,
        }
    }

    async fn set_websockets(&self, allowed: bool, version: u64) {
        let mut service = proxied_service(self.tenant, self.device, self.service);
        service.capabilities["proxy_options"] = serde_json::json!({ "websockets": allowed });
        service.version = version;
        let fixture = CatalogFixture {
            services: vec![service],
            ..CatalogFixture::default()
        };
        let written = self.catalog.seed_fixture(&fixture).await;
        written.expect("change the service");
    }

    pub(super) async fn connect(&self) -> TcpStream {
        self.connect_as(&self.authorization, self.device, self.service)
            .await
    }

    pub(super) async fn connect_as(
        &self,
        authorization: &str,
        device: Uuid,
        service: Uuid,
    ) -> TcpStream {
        let mut socket = TcpStream::connect(self.address).await.expect("connect");
        let request = format!(
            "GET /exit-wait HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\
             Authorization: {}\r\nx-exit-node-id: {}\r\nx-service-id: {}\r\n\r\n",
            authorization, device, service
        );
        socket.write_all(request.as_bytes()).await.expect("write");
        socket
    }

    pub(super) async fn call(&self) -> JoinHandle<Reply> {
        let socket = self.connect().await;
        tokio::spawn(read(socket))
    }

    /// Start calls and return once all of them wait.
    pub(super) async fn waiting(&self, calls: usize) -> Vec<JoinHandle<Reply>> {
        let mut started = Vec::new();
        for _ in 0..calls {
            // The relay-wide permits also cover the time before the wait, so
            // start no more calls at once than there are permits.
            started.push(self.call().await);
            self.until_waiting(started.len()).await;
        }
        started
    }

    pub(super) async fn until_waiting(&self, calls: usize) {
        timeout(BUDGET, async {
            while self.scoped.waiting().await != calls {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the calls wait");
    }

    /// Every permit and place is back, and the waits ended in these ways.
    pub(super) async fn assert_nothing_is_held(mut self, ended: &[(WaitOutcome, u64)]) {
        self.held.clear();
        timeout(BUDGET, async {
            while self.admission.available_permits() != self.limits.max_pending_operations
                || self.scoped.tracked_scopes().await != 0
                || self.scoped.waiting().await != 0
            {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("every permit and place comes back");
        let expected = WaitOutcome::ALL.map(|outcome| {
            let count = ended.iter().find(|(ended, _)| *ended == outcome);
            count.map_or(0, |(_, count)| *count)
        });
        let totals = self.diagnostics.exit_waits().totals();
        assert_eq!((totals.current, totals.outcomes), (0, expected));
    }
}

/// Signs tokens that one verifier accepts until its key is withdrawn.
pub(super) struct Signer {
    key: EncodingKey,
    keys: OidcKeyPublisher,
}

impl Signer {
    fn new() -> (Arc<OidcVerifier>, Self) {
        let (key, approved) = rsa_key(KID);
        let config =
            OidcConfig::new(ISSUER, [AUDIENCE.to_owned()], vec![approved]).expect("config");
        let (verifier, keys) =
            OidcVerifier::new_refreshable(config, Duration::from_secs(600)).expect("verifier");
        (Arc::new(verifier), Self { key, keys })
    }

    fn bearer(&self, subject: &str) -> String {
        self.bearer_for(subject, 300)
    }

    fn bearer_for(&self, subject: &str, seconds: i64) -> String {
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(KID.to_owned());
        let claims = Claims {
            iss: ISSUER,
            sub: subject,
            aud: AUDIENCE,
            exp: Utc::now().timestamp() + seconds,
            scope: crate::HTTP_FORWARD_OPERATION,
        };
        let token = encode(&header, &claims, &self.key).expect("synthetic token");
        format!("Bearer {token}")
    }

    fn withdraw_key(&self) {
        let (_, other) = rsa_key("exit-wait-next");
        self.keys.replace(vec![other]).expect("another key");
    }
}

fn rsa_key(kid: &str) -> (EncodingKey, ApprovedJwk) {
    let key = KeyPair::generate_rsa_for(&rcgen::PKCS_RSA_SHA256, rcgen::RsaKeySize::_2048)
        .expect("signing key");
    let private = EncodingKey::from_rsa_pem(key.serialize_pem().as_bytes()).expect("RSA key");
    let approved = ApprovedJwk::from_rsa_pem(kid, key.public_key_pem().as_bytes());
    (private, approved.expect("approved key"))
}

pub(super) fn identity() -> (Arc<OidcVerifier>, String) {
    let (verifier, signer) = Signer::new();
    (verifier, signer.bearer(SUBJECT))
}

pub(super) async fn seed(
    catalog: &MemoryCatalog,
    subject: &str,
    tenant_id: Uuid,
    user_id: Uuid,
    device_id: Uuid,
    id: Uuid,
) {
    let service = proxied_service(tenant_id, device_id, id);
    let label = || "exit-wait".to_owned();
    catalog
        .seed_fixture(&CatalogFixture {
            tenants: vec![TenantRecord {
                tenant_id,
                display_name: label(),
                active: true,
            }],
            users: vec![UserRecord {
                user_id,
                display_name: label(),
            }],
            identities: vec![PrincipalIdentity {
                issuer: ISSUER.to_owned(),
                subject: subject.to_owned(),
                user_id,
            }],
            memberships: vec![MembershipRecord {
                tenant_id,
                user_id,
                role: MembershipRole::Member,
                active: true,
            }],
            devices: vec![FixtureDevice {
                tenant_id,
                device_id,
                owner_user_id: user_id,
                display_name: label(),
                active: true,
                last_seen_at: None,
            }],
            services: vec![service],
            grants: vec![GrantSpec {
                tenant_id,
                principal_id: user_id,
                device_id,
                service_id: id,
                permissions: PermissionSet {
                    operations: [crate::HTTP_FORWARD_OPERATION.to_owned()]
                        .into_iter()
                        .collect(),
                },
                constraints: serde_json::json!({}),
                expires_at: None,
                active: true,
            }],
            ..CatalogFixture::default()
        })
        .await
        .expect("seed catalog");
}

fn proxied_service(tenant_id: Uuid, device_id: Uuid, service_id: Uuid) -> ServiceSpec {
    ServiceSpec {
        tenant_id,
        device_id,
        service_id,
        service_type: crate::HTTP_FORWARD_SERVICE_TYPE.to_owned(),
        display_name: "exit-wait".to_owned(),
        capabilities: serde_json::json!({
            "operations": [crate::HTTP_FORWARD_OPERATION],
            "http_forward_profile": tunnel_http_forward::proxy::PROFILE_ID,
        }),
        version: 1,
        active: true,
    }
}

pub(super) async fn read(mut socket: TcpStream) -> Reply {
    timeout(BUDGET, async {
        let mut raw = Vec::new();
        socket.read_to_end(&mut raw).await.expect("read response");
        let text = String::from_utf8(raw).expect("UTF-8 response");
        let (head, body) = text.split_once("\r\n\r\n").expect("response head");
        let status = head
            .split_whitespace()
            .nth(1)
            .and_then(|code| code.parse().ok())
            .expect("status");
        (status, serde_json::from_str(body).expect("a JSON answer"))
    })
    .await
    .expect("answered in time")
}

/// The answer's status and code. No call here can have reached an exit.
#[track_caller]
pub(super) fn assert_refused(reply: &Reply, status: u16, code: &str, message: &str) {
    let (got, body) = reply;
    let body = body.get("error").unwrap_or(body);
    assert_eq!(
        (*got, body["code"].as_str()),
        (status, Some(code)),
        "{body}"
    );
    assert_eq!(body["execution"], "not_dispatched", "{body}");
    let text = body["message"].as_str().unwrap_or_default();
    assert!(text.contains(message), "{body}");
}

#[tokio::test]
async fn every_call_that_waits_for_an_exit_that_goes_away_gets_an_answer() {
    const CALLS: usize = 60;
    let mut stage = Stage::start(64, Duration::from_secs(5)).await;
    let calls = stage.waiting(CALLS).await;
    // A waiting call holds none of the eight relay-wide permits.
    assert_eq!(stage.admission.available_permits(), 8);
    // The exit's own calls end with it, which frees its slots.
    stage.held.clear();
    for call in calls {
        let reply = call.await.expect("one answer for each call");
        assert_refused(&reply, 503, "DEVICE_OFFLINE", "did not complete");
    }
    let calls = u64::try_from(CALLS).unwrap();
    stage
        .assert_nothing_is_held(&[(WaitOutcome::Unavailable, calls)])
        .await;
}

#[tokio::test]
async fn a_full_exit_says_which_limit_refused_the_call() {
    let wait = Duration::from_millis(1_500);
    let stage = Stage::start(1, wait).await;
    let started = Instant::now();
    let first = stage.waiting(1).await.remove(0);
    let second = stage.call().await.await.expect("an answer");
    assert!(started.elapsed() < wait, "a full queue refuses at once");
    assert_refused(&second, 429, "ADMISSION_LIMIT", "so is its waiting queue");
    let first = first.await.expect("an answer");
    assert!(started.elapsed() >= wait, "the first call waits its time");
    assert_refused(&first, 429, "ADMISSION_LIMIT", "within its waiting time");
    assert_eq!(first.1["retryable"], true);
    stage
        .assert_nothing_is_held(&[(WaitOutcome::TimedOut, 1), (WaitOutcome::ExitQueueFull, 1)])
        .await;
}

#[tokio::test]
async fn waiting_can_be_turned_off_with_either_setting() {
    for (places, wait) in [(0, Duration::from_secs(5)), (64, Duration::ZERO)] {
        let stage = Stage::start(places, wait).await;
        let started = Instant::now();
        let reply = stage.call().await.await.expect("an answer");
        assert!(started.elapsed() < Duration::from_secs(4));
        assert_refused(&reply, 429, "ADMISSION_LIMIT", "every request slot");
        stage
            .assert_nothing_is_held(&[(WaitOutcome::WaitingOff, 1)])
            .await;
    }
}

#[tokio::test]
async fn a_grant_withdrawn_during_the_wait_stops_the_call() {
    let mut stage = Stage::start(4, Duration::from_secs(5)).await;
    let call = stage.waiting(1).await.remove(0);
    let (tenant, user) = (stage.tenant, stage.user);
    stage
        .catalog
        .revoke_grant(tenant, user, stage.device, stage.service, Utc::now())
        .await
        .expect("revoke");
    stage.held.clear();
    let (status, body) = call.await.expect("an answer");
    assert!(matches!(status, 403 | 404), "{status} {body}");
    stage
        .assert_nothing_is_held(&[(WaitOutcome::AccessWithdrawn, 1)])
        .await;
}

/// A call that waited runs only on a token that still counts then.
#[tokio::test]
async fn a_key_withdrawn_while_a_call_waits_for_an_exit_stops_the_call() {
    let mut stage = Stage::start(4, Duration::from_secs(5)).await;
    let call = stage.waiting(1).await.remove(0);
    stage.signer.withdraw_key();
    stage.held.clear();
    let (status, body) = call.await.expect("an answer");
    assert_eq!(status, 401, "{body}");
    stage
        .assert_nothing_is_held(&[(WaitOutcome::AccessWithdrawn, 1)])
        .await;
}

#[tokio::test]
async fn a_token_is_checked_again_after_the_wait_for_a_full_relay() {
    #[derive(Clone, Copy, Debug)]
    enum Meanwhile {
        Nothing,
        KeyWithdrawn,
        TokenExpired,
    }
    for meanwhile in [
        Meanwhile::Nothing,
        Meanwhile::KeyWithdrawn,
        Meanwhile::TokenExpired,
    ] {
        let mut stage = Stage::start(4, Duration::from_secs(5)).await;
        stage.held.clear();
        let all = Arc::clone(&stage.admission)
            .try_acquire_many_owned(8)
            .expect("every permit");
        let mut authorization = stage.authorization.clone();
        if matches!(meanwhile, Meanwhile::TokenExpired) {
            // Tokens end on a whole second, so start with one.
            let into = Utc::now().timestamp_subsec_millis().min(999);
            tokio::time::sleep(Duration::from_millis(u64::from(1_010 - into))).await;
            authorization = stage.signer.bearer_for(SUBJECT, 1);
        }
        let ends = Instant::now() + Duration::from_secs(1);
        let socket = stage.connect_as(&authorization, stage.device, stage.service);
        let call = tokio::spawn(read(socket.await));
        timeout(BUDGET, async {
            while stage.diagnostics.call_waits().totals().current != 1 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the call waits");
        match meanwhile {
            Meanwhile::Nothing => {}
            Meanwhile::KeyWithdrawn => stage.signer.withdraw_key(),
            Meanwhile::TokenExpired => tokio::time::sleep_until(ends).await,
        }
        drop(all);
        let (status, body) = call.await.expect("an answer");
        // No exit is connected, which only a call that may run finds out.
        let expected = match meanwhile {
            Meanwhile::Nothing => 503,
            Meanwhile::KeyWithdrawn | Meanwhile::TokenExpired => 401,
        };
        assert_eq!(status, expected, "{meanwhile:?}: {body}");
        assert_eq!(body["execution"], "not_dispatched", "{meanwhile:?}: {body}");
        stage.assert_nothing_is_held(&[]).await;
    }
}

/// The same request waits first for the relay, then for the exit. A new
/// request must redeem its own reference even if the caller is unchanged.
#[tokio::test]
async fn a_one_use_proof_survives_both_waits_but_never_expiry_or_revocation() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tunnel_catalog::{
        CallerAuth, CallerAuthLimits, CallerAuthPolicy, CallerIdentityProvider, CallerKind,
        CallerPrincipal, CallerVerificationError, CallerVerificationFuture,
        CallerVerificationRequest, VerifiedCallerContext as VerifiedCaller,
    };

    struct Redeemer {
        calls: AtomicUsize,
        lifetime: chrono::Duration,
    }
    impl CallerIdentityProvider for Redeemer {
        fn verify<'a>(
            &'a self,
            request: CallerVerificationRequest<'a>,
        ) -> CallerVerificationFuture<'a> {
            Box::pin(async move {
                if request.credentials.authorization.is_none()
                    || self.calls.fetch_add(1, Ordering::SeqCst) != 0
                {
                    return Err(CallerVerificationError::Rejected);
                }
                Ok(VerifiedCaller::new(
                    CallerPrincipal::new(CallerKind::User, ISSUER, SUBJECT).unwrap(),
                    None,
                    [crate::HTTP_FORWARD_OPERATION.to_string()].into(),
                    Utc::now() + self.lifetime,
                )
                .unwrap())
            })
        }
    }
    #[derive(Clone, Copy, Debug)]
    enum DuringWait {
        Unchanged,
        Expires,
        Revoked,
    }

    for action in [
        DuringWait::Unchanged,
        DuringWait::Expires,
        DuringWait::Revoked,
    ] {
        let redeemer = Arc::new(Redeemer {
            calls: AtomicUsize::new(0),
            lifetime: chrono::Duration::seconds(if matches!(action, DuringWait::Expires) {
                1
            } else {
                60
            }),
        });
        let auth = CallerAuth::new(
            CallerAuthPolicy::provider(redeemer.clone()).with_single_use_credentials(),
            CallerAuthLimits::default(),
        )
        .unwrap();
        let mut stage = Stage::with_auth(
            RelayLimits {
                max_pending_operations: 8,
                max_pending_operations_per_owner: 2,
                max_waiting_per_exit: Some(4),
                max_exit_wait: Some(Duration::from_secs(5)),
                ..RelayLimits::default()
            },
            Some(Arc::new(auth)),
        )
        .await;
        let permits = stage.admission.available_permits();
        let all = Arc::clone(&stage.admission)
            .try_acquire_many_owned(u32::try_from(permits).unwrap())
            .unwrap();
        let call = stage.call().await;
        timeout(BUDGET, async {
            while stage.diagnostics.call_waits().totals().current != 1 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the call waits for the relay");
        drop(all);
        stage.until_waiting(1).await;
        match action {
            DuringWait::Unchanged => {}
            DuringWait::Expires => tokio::time::sleep(Duration::from_millis(1050)).await,
            DuringWait::Revoked => {
                stage
                    .catalog
                    .revoke_grant(
                        stage.tenant,
                        stage.user,
                        stage.device,
                        stage.service,
                        Utc::now(),
                    )
                    .await
                    .expect("revoke");
            }
        }
        stage.held.clear();
        let reply = call.await.expect("an answer");
        assert_eq!(redeemer.calls.load(Ordering::SeqCst), 1);
        let outcome = match action {
            DuringWait::Unchanged => {
                assert_refused(&reply, 503, "DEVICE_OFFLINE", "");
                WaitOutcome::Unavailable
            }
            DuringWait::Expires => {
                assert_refused(&reply, 401, "UNAUTHORIZED", super::CONSUMER_TOKEN_REFUSED);
                WaitOutcome::AccessWithdrawn
            }
            DuringWait::Revoked => {
                assert!(matches!(reply.0, 403 | 404), "{reply:?}");
                WaitOutcome::AccessWithdrawn
            }
        };
        let replay = stage.call().await.await.unwrap();
        assert!(matches!(replay.0, 401 | 403), "{replay:?}");
        assert_eq!(redeemer.calls.load(Ordering::SeqCst), 2);
        stage.assert_nothing_is_held(&[(outcome, 1)]).await;
    }
}

/// The newest call of the caller with the most gives way to another caller,
/// and is told the same as a call that finds the line full.
#[tokio::test]
async fn a_call_that_gives_way_is_refused_like_one_at_a_full_line() {
    let mut stage = Stage::with_limits(RelayLimits {
        max_pending_operations: 8,
        max_pending_operations_per_owner: 8,
        max_waiting_calls: 3,
        ..RelayLimits::default()
    })
    .await;
    stage.held.clear();
    let all = Arc::clone(&stage.admission)
        .try_acquire_many_owned(8)
        .expect("every permit");
    let waits = |stage: &Stage| stage.diagnostics.call_waits().totals();
    let mut calls = Vec::new();
    for waiting in 1..=3 {
        calls.push(stage.call().await);
        while waits(&stage).current != waiting {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }
    let at_a_full_line = stage.call().await.await.expect("an answer");
    let other = stage.signer.bearer("another-caller");
    let other = stage.connect_as(&other, stage.device, stage.service).await;
    let gave_way = calls.pop().expect("the newest call");
    let gave_way = gave_way.await.expect("an answer");
    assert_refused(&gave_way, 429, "ADMISSION_LIMIT", "");
    assert_eq!(gave_way.1["retryable"], true);
    assert!(gave_way.1["retry_after_ms"].as_u64() > Some(0));
    assert_eq!(gave_way, at_a_full_line);
    assert_eq!(waits(&stage).current, 3);
    drop(all);
    for call in calls {
        let reply = call.await.expect("an answer");
        assert_refused(&reply, 503, "DEVICE_OFFLINE", "");
    }
    // It had its turn, and only then is found to be unknown.
    let (status, body) = read(other).await;
    assert_eq!(status, 401, "{body}");
    stage.assert_nothing_is_held(&[]).await;
}

/// Each route asks before the wait whether the relay is in its group. A relay
/// that left the group during the wait must not pass the call on.
#[tokio::test]
async fn a_relay_that_left_its_group_during_the_wait_passes_no_call_on() {
    let mut stage = Stage::start(4, Duration::from_secs(5)).await;
    stage.held.clear();
    let peer = super::device_proof::tests::unready_peer(Arc::clone(&stage.catalog));
    let state = HttpState::from(HttpStateFields {
        peer: Some(peer),
        ..(*stage.state).clone()
    });
    let all = Arc::clone(&stage.admission)
        .try_acquire_many_owned(8)
        .expect("every permit");
    let freed = async {
        while stage.diagnostics.call_waits().totals().current != 1 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        drop(all);
    };
    let credentials = tunnel_catalog::CallerCredentials {
        authorization: Some(&stage.authorization),
        user_context: None,
    };
    let context = tunnel_catalog::CallerRequestContext {
        route: tunnel_catalog::CallerRoute::HttpForward,
        operation: crate::HTTP_FORWARD_OPERATION,
        is_upgrade: true,
        original_path: None,
        transport_identity: None,
    };
    let (entered, ()) = tokio::join!(state.enter(credentials, context, None, None), freed);
    assert!(matches!(entered, Err(super::NotEntered::Unready)));
    drop(entered);
    stage.assert_nothing_is_held(&[]).await;
}

/// The settings of a service are read again after the wait, as its grant is.
#[tokio::test]
async fn a_websocket_that_waited_needs_a_service_that_still_allows_it() {
    for still_allowed in [true, false] {
        let mut stage = Stage::start(4, Duration::from_secs(5)).await;
        stage.set_websockets(true, 2).await;
        let mut socket = TcpStream::connect(stage.address).await.expect("connect");
        let opening = format!(
            "GET /live HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: Upgrade, close\r\n\
             Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nAuthorization: {}\r\n\
             x-exit-node-id: {}\r\nx-service-id: {}\r\n\r\n",
            stage.authorization, stage.device, stage.service
        );
        socket.write_all(opening.as_bytes()).await.expect("write");
        stage.until_waiting(1).await;
        if !still_allowed {
            stage.set_websockets(false, 3).await;
        }
        stage.held.clear();
        let reply = read(socket).await;
        // No exit is connected, so a WebSocket that is still allowed gets as
        // far as finding that out.
        let outcome = if still_allowed {
            assert_refused(&reply, 503, "DEVICE_OFFLINE", "");
            WaitOutcome::Unavailable
        } else {
            assert_refused(&reply, 400, "HTTP_INVALID_HEAD", "");
            WaitOutcome::AccessWithdrawn
        };
        stage.assert_nothing_is_held(&[(outcome, 1)]).await;
    }
}

#[tokio::test]
async fn a_caller_that_leaves_gives_its_place_back() {
    let stage = Stage::start(1, Duration::from_secs(5)).await;
    let gone = stage.connect().await;
    stage.until_waiting(1).await;
    drop(gone);
    stage.until_waiting(0).await;
    // The place is free again.
    let next = stage.waiting(1).await.remove(0);
    next.abort();
    stage.until_waiting(0).await;
    stage
        .assert_nothing_is_held(&[(WaitOutcome::CallerLeft, 2)])
        .await;
}

/// Tenant A has two full exits with calls waiting for both. Tenant B calls an
/// idle exit. Calls that waited must leave room for it.
#[tokio::test]
async fn a_backlog_of_one_tenant_leaves_room_for_another_tenants_idle_exit() {
    const PERMITS: usize = 4;
    for (reserve, status, code) in [(1, 503, "DEVICE_OFFLINE"), (0, 429, "ADMISSION_LIMIT")] {
        let mut stage = Stage::with_limits(RelayLimits {
            max_pending_operations: PERMITS,
            max_pending_operations_per_owner: 2,
            max_waiting_per_exit: Some(64),
            max_exit_wait: Some(Duration::from_secs(5)),
            new_call_reserve: Some(reserve),
            ..RelayLimits::default()
        })
        .await;
        let [second, other_tenant, other_user, idle] = std::array::from_fn(|_| Uuid::new_v4());
        let service = stage.service;
        seed(
            &stage.catalog,
            SUBJECT,
            stage.tenant,
            stage.user,
            second,
            service,
        )
        .await;
        seed(
            &stage.catalog,
            "another-caller",
            other_tenant,
            other_user,
            idle,
            service,
        )
        .await;
        let scope = OwnerScope::new(stage.tenant, second);
        for _ in 0..2 {
            let slot = stage.scoped.try_acquire(scope, Uuid::nil()).await;
            stage.held.push(slot.expect("a free slot"));
        }
        // Three calls wait for each exit.
        let mut backlog = Vec::new();
        for device in [stage.device, second] {
            for _ in 0..3 {
                let socket = stage
                    .connect_as(&stage.authorization, device, service)
                    .await;
                backlog.push(tokio::spawn(read(socket)));
                stage.until_waiting(backlog.len()).await;
            }
        }
        // The calls that run on both exits have every permit, then end.
        let running = Arc::clone(&stage.admission)
            .try_acquire_many_owned(u32::try_from(PERMITS).unwrap())
            .expect("every permit");
        stage.gate.hold(stage.tenant);
        stage.held.clear();
        // With no permit free, each exit gives out only its first slot.
        stage.until_waiting(4).await;
        drop(running);
        stage.gate.until_held(PERMITS - reserve).await;

        let other = stage.signer.bearer("another-caller");
        let reply = read(stage.connect_as(&other, idle, service).await).await;
        let body = reply.1.get("error").unwrap_or(&reply.1);
        assert_eq!((reply.0, body["code"].as_str()), (status, Some(code)));

        stage.gate.release(stage.tenant);
        for call in backlog {
            let reply = call.await.expect("an answer");
            assert_refused(&reply, 503, "DEVICE_OFFLINE", "did not complete");
        }
        stage
            .assert_nothing_is_held(&[(WaitOutcome::Unavailable, 6)])
            .await;
    }
}

#[tokio::test]
async fn a_call_with_a_slot_but_no_relay_permit_says_that_the_relay_is_full() {
    let wait = Duration::from_millis(500);
    let mut stage = Stage::start(4, wait).await;
    let started = Instant::now();
    let call = stage.waiting(1).await.remove(0);
    let others = Arc::clone(&stage.admission)
        .try_acquire_many_owned(8)
        .expect("every permit");
    stage.held.clear();
    let reply = call.await.expect("an answer");
    assert!(started.elapsed() >= wait, "it waits its time");
    assert_refused(&reply, 429, "ADMISSION_LIMIT", "this exit has room");
    drop(others);
    stage
        .assert_nothing_is_held(&[(WaitOutcome::RelayFull, 1)])
        .await;
}
