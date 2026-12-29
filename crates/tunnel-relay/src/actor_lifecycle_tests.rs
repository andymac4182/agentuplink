use std::{
    collections::BTreeSet,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

use super::{
    Command, ControlOutbound, DataOutbound, Relay, RelayError, RelayHandle, RelayOptions,
    RunningRelay, spawn_transport_listener,
};
use async_trait::async_trait;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use rcgen::{CertificateParams, KeyPair};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::Notify,
    task::JoinHandle,
    time::timeout,
};
use tokio_util::sync::CancellationToken;
use tunnel_catalog::{
    ApprovedJwk, AttachmentTicket, AttachmentTicketConsumeRequest, AttachmentTicketIssueRequest,
    AuthenticatedConsumer, Catalog, CatalogError, CatalogFixture, ConsumedAttachmentTicket,
    CredentialRecord, DeviceIdentity, DeviceListFilter, DeviceSummary, FixtureDevice,
    GrantSnapshot, GrantSpec, MembershipRecord, MembershipRole, MemoryCatalog, OidcConfig,
    OidcVerifier, OwnerClaim, OwnerClaimRequest, OwnerToken, PermissionSet, SignedMembershipRecord,
    TenantRecord, UserRecord,
};
use tunnel_protocol::{ControlMessage, Opened, frame::FrameKind};
use tunnel_transport::load_server_config_from_pem;
use uuid::Uuid;

fn test_oidc() -> Arc<OidcVerifier> {
    let jwk = ApprovedJwk::from_ed25519_der("lifecycle", &[0_u8; 32]).expect("test OIDC key");
    let oidc_config = OidcConfig::new("https://issuer.example", ["audience".to_owned()], vec![jwk])
        .expect("test OIDC config");
    Arc::new(OidcVerifier::new(oidc_config).expect("test OIDC verifier"))
}

fn test_handle_with_cancel(cancel: CancellationToken) -> RelayHandle {
    test_handle_with_catalog(
        cancel,
        Arc::new(MemoryCatalog::new()),
        Duration::from_secs(30),
    )
}

fn test_handle_with_catalog(
    cancel: CancellationToken,
    catalog: Arc<dyn Catalog>,
    owner_lease: Duration,
) -> RelayHandle {
    let mut options = RelayOptions::new(test_oidc());
    options.shutdown = cancel;
    options.owner_lease = owner_lease;
    RelayHandle::spawn(options, catalog)
}

fn test_handle() -> RelayHandle {
    test_handle_with_cancel(CancellationToken::new())
}

fn listener_until_cancel(
    cancel: CancellationToken,
    finished: Arc<AtomicUsize>,
) -> JoinHandle<Result<(), tunnel_transport::TransportError>> {
    tokio::spawn(async move {
        cancel.cancelled().await;
        finished.fetch_add(1, Ordering::AcqRel);
        Ok::<(), tunnel_transport::TransportError>(())
    })
}

async fn panic_listener() -> Result<(), tunnel_transport::TransportError> {
    panic!("synthetic listener panic");
}

const LIFECYCLE_SPKI: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn lifecycle_fixture() -> (CatalogFixture, Uuid, Uuid) {
    let tenant_id = Uuid::from_u128(101);
    let user_id = Uuid::from_u128(111);
    let device_id = Uuid::from_u128(121);
    let now = Utc::now();
    (
        CatalogFixture {
            tenants: vec![TenantRecord {
                tenant_id,
                display_name: "lifecycle-tenant".to_owned(),
                active: true,
            }],
            users: vec![UserRecord {
                user_id,
                display_name: "Lifecycle User".to_owned(),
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
                display_name: "Lifecycle Device".to_owned(),
                active: true,
                last_seen_at: Some(now),
            }],
            credentials: vec![CredentialRecord {
                tenant_id,
                device_id,
                credential_id: Uuid::from_u128(141),
                spki_fingerprint: LIFECYCLE_SPKI.to_owned(),
                serial: Some("lifecycle".to_owned()),
                not_before: now - ChronoDuration::seconds(1),
                expires_at: now + ChronoDuration::hours(1),
                revoked_at: None,
                active: true,
            }],
            ..CatalogFixture::default()
        },
        tenant_id,
        device_id,
    )
}

fn lifecycle_hello(device_id: Uuid) -> tunnel_protocol::Hello {
    let mut hello = tunnel_protocol::Hello::new(
        "lifecycle-registration",
        device_id.to_string(),
        u16::from(crate::PROTOCOL_MAJOR),
        0,
    );
    hello.features.push("echo".to_owned());
    hello
}

#[derive(Clone)]
struct HeldCatalog {
    inner: MemoryCatalog,
    claim_committed: Arc<AtomicBool>,
    claim_seen: Arc<Notify>,
    release_claim: Arc<Notify>,
    hold_claim_after_commit: Arc<AtomicBool>,
    panic_on_claim: Arc<AtomicBool>,
    renew_seen: Arc<Notify>,
    renew_started: Arc<AtomicBool>,
    release_renew: Arc<Notify>,
    hold_renew: Arc<AtomicBool>,
    release_delay_ms: Arc<AtomicU64>,
    release_attempts: Arc<AtomicUsize>,
    stall_release: Option<(usize, CancellationToken)>,
    releases_in_flight: Arc<AtomicUsize>,
    max_releases_in_flight: Arc<AtomicUsize>,
    /// M6-C40: `establish_node_fence` writes the fence and then reports a
    /// failure, as a write whose reply was lost does.
    establish_lands_then_errors: Arc<AtomicBool>,
}

impl HeldCatalog {
    fn new() -> Self {
        Self {
            inner: MemoryCatalog::new(),
            claim_committed: Arc::new(AtomicBool::new(false)),
            claim_seen: Arc::new(Notify::new()),
            release_claim: Arc::new(Notify::new()),
            hold_claim_after_commit: Arc::new(AtomicBool::new(false)),
            panic_on_claim: Arc::new(AtomicBool::new(false)),
            renew_seen: Arc::new(Notify::new()),
            renew_started: Arc::new(AtomicBool::new(false)),
            release_renew: Arc::new(Notify::new()),
            hold_renew: Arc::new(AtomicBool::new(false)),
            release_delay_ms: Arc::new(AtomicU64::new(0)),
            release_attempts: Arc::default(),
            stall_release: None,
            releases_in_flight: Arc::new(AtomicUsize::new(0)),
            max_releases_in_flight: Arc::new(AtomicUsize::new(0)),
            establish_lands_then_errors: Arc::new(AtomicBool::new(false)),
        }
    }

    async fn wait_for(flag: &AtomicBool, seen: &Notify) {
        loop {
            if flag.load(Ordering::Acquire) {
                return;
            }
            let notified = seen.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if flag.load(Ordering::Acquire) {
                return;
            }
            notified.await;
        }
    }

    async fn wait_for_claim(&self) {
        Self::wait_for(&self.claim_committed, &self.claim_seen).await;
    }

    async fn wait_for_renewal(&self) {
        Self::wait_for(&self.renew_started, &self.renew_seen).await;
    }

    async fn identity(&self, at: DateTime<Utc>) -> DeviceIdentity {
        self.inner
            .resolve_device(LIFECYCLE_SPKI, at)
            .await
            .expect("lifecycle identity lookup")
            .expect("lifecycle fixture identity")
    }
}

#[async_trait]
impl Catalog for HeldCatalog {
    /// The node boot fence (M6-C40) is the inner catalog's.
    async fn establish_node_fence(
        &self,
        boot: &tunnel_catalog::RelayBeacon,
        ttl: std::time::Duration,
    ) -> std::result::Result<(), tunnel_catalog::CatalogError> {
        self.inner.establish_node_fence(boot, ttl).await?;
        if self.establish_lands_then_errors.load(Ordering::Acquire) {
            return Err(CatalogError::Serialization(
                "test: the fence write landed and its reply was lost".to_owned(),
            ));
        }
        Ok(())
    }

    async fn refresh_node_fence(
        &self,
        boot: &tunnel_catalog::RelayBeacon,
        ttl: std::time::Duration,
    ) -> std::result::Result<tunnel_catalog::NodeFenceState, tunnel_catalog::CatalogError> {
        self.inner.refresh_node_fence(boot, ttl).await
    }

    async fn read_node_fence(
        &self,
        boot: &tunnel_catalog::RelayBeacon,
    ) -> std::result::Result<tunnel_catalog::NodeFenceState, tunnel_catalog::CatalogError> {
        self.inner.read_node_fence(boot).await
    }

    async fn clear_node_fence(
        &self,
        boot: &tunnel_catalog::RelayBeacon,
    ) -> std::result::Result<bool, tunnel_catalog::CatalogError> {
        self.inner.clear_node_fence(boot).await
    }

    async fn resolve_device(
        &self,
        spki_fingerprint: &str,
        at: DateTime<Utc>,
    ) -> Result<Option<DeviceIdentity>, CatalogError> {
        self.inner.resolve_device(spki_fingerprint, at).await
    }

    async fn resolve_consumer(
        &self,
        issuer: &str,
        subject: &str,
        tenant_id: Option<Uuid>,
    ) -> Result<Option<AuthenticatedConsumer>, CatalogError> {
        self.inner
            .resolve_consumer(issuer, subject, tenant_id)
            .await
    }

    async fn authorize(
        &self,
        principal: &AuthenticatedConsumer,
        device_id: Uuid,
        service_id: Uuid,
        read_started_at: DateTime<Utc>,
        at: DateTime<Utc>,
    ) -> Result<Option<GrantSnapshot>, CatalogError> {
        self.inner
            .authorize(principal, device_id, service_id, read_started_at, at)
            .await
    }

    async fn list_devices_filtered(
        &self,
        principal: &AuthenticatedConsumer,
        filter: &DeviceListFilter,
        at: DateTime<Utc>,
    ) -> Result<Vec<DeviceSummary>, CatalogError> {
        self.inner
            .list_devices_filtered(principal, filter, at)
            .await
    }

    async fn upsert_grant(&self, spec: &GrantSpec) -> Result<GrantSnapshot, CatalogError> {
        self.inner.upsert_grant(spec).await
    }

    async fn revoke_grant(
        &self,
        tenant_id: Uuid,
        principal_id: Uuid,
        device_id: Uuid,
        service_id: Uuid,
        at: DateTime<Utc>,
    ) -> Result<u64, CatalogError> {
        self.inner
            .revoke_grant(tenant_id, principal_id, device_id, service_id, at)
            .await
    }

    async fn revoke_device(
        &self,
        tenant_id: Uuid,
        device_id: Uuid,
        at: DateTime<Utc>,
    ) -> Result<u64, CatalogError> {
        self.inner.revoke_device(tenant_id, device_id, at).await
    }

    async fn revoke_credential(
        &self,
        tenant_id: Uuid,
        device_id: Uuid,
        credential_id: Uuid,
        at: DateTime<Utc>,
    ) -> Result<u64, CatalogError> {
        self.inner
            .revoke_credential(tenant_id, device_id, credential_id, at)
            .await
    }

    async fn seed_fixture(&self, fixture: &CatalogFixture) -> Result<(), CatalogError> {
        self.inner.seed_fixture(fixture).await
    }

    async fn claim_owner(&self, request: &OwnerClaimRequest) -> Result<OwnerClaim, CatalogError> {
        if self.panic_on_claim.load(Ordering::Acquire) {
            panic!("synthetic background registration panic");
        }
        let claim = self.inner.claim_owner(request).await?;
        self.claim_committed.store(true, Ordering::Release);
        self.claim_seen.notify_waiters();
        if self.hold_claim_after_commit.load(Ordering::Acquire) {
            self.release_claim.notified().await;
        }
        Ok(claim)
    }

    async fn renew_owner(
        &self,
        token: &OwnerToken,
        lease_expires_at: DateTime<Utc>,
    ) -> Result<bool, CatalogError> {
        if self.hold_renew.load(Ordering::Acquire) {
            self.renew_started.store(true, Ordering::Release);
            self.renew_seen.notify_waiters();
            self.release_renew.notified().await;
        }
        self.inner.renew_owner(token, lease_expires_at).await
    }

    async fn release_owner(&self, token: &OwnerToken) -> Result<bool, CatalogError> {
        // A test may drop the catalog future while this attempt is held.
        struct InFlight<'a>(&'a AtomicUsize);
        impl Drop for InFlight<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::AcqRel);
            }
        }
        let active = self.releases_in_flight.fetch_add(1, Ordering::AcqRel) + 1;
        let _attempt = InFlight(&self.releases_in_flight);
        self.max_releases_in_flight
            .fetch_max(active, Ordering::AcqRel);
        let attempt = self.release_attempts.fetch_add(1, Ordering::AcqRel) + 1;
        if let Some((hold, entered)) = &self.stall_release
            && attempt == *hold
        {
            // Stall only this attempt, before the catalog sees it. An
            // inherited exact-token retry can complete normally.
            entered.cancel();
            std::future::pending::<()>().await;
        }
        let delay = self.release_delay_ms.load(Ordering::Acquire);
        if delay > 0 {
            tokio::time::sleep(Duration::from_millis(delay)).await;
        }
        self.inner.release_owner(token).await
    }

    async fn current_owner(
        &self,
        tenant_id: Uuid,
        device_id: Uuid,
        at: DateTime<Utc>,
    ) -> Result<Option<OwnerClaim>, CatalogError> {
        self.inner.current_owner(tenant_id, device_id, at).await
    }

    async fn issue_attachment_ticket(
        &self,
        request: &AttachmentTicketIssueRequest,
    ) -> Result<AttachmentTicket, CatalogError> {
        self.inner.issue_attachment_ticket(request).await
    }

    async fn consume_attachment_ticket(
        &self,
        request: &AttachmentTicketConsumeRequest,
    ) -> Result<ConsumedAttachmentTicket, CatalogError> {
        self.inner.consume_attachment_ticket(request).await
    }

    async fn read_signed_membership(&self) -> Result<Option<SignedMembershipRecord>, CatalogError> {
        self.inner.read_signed_membership().await
    }
}

async fn prepared_lifecycle_catalog() -> (HeldCatalog, Uuid, Uuid, DeviceIdentity) {
    let catalog = HeldCatalog::new();
    let (fixture, tenant_id, device_id) = lifecycle_fixture();
    catalog
        .seed_fixture(&fixture)
        .await
        .expect("seed lifecycle catalog fixture");
    let identity = catalog.identity(Utc::now()).await;
    (catalog, tenant_id, device_id, identity)
}

#[tokio::test]
async fn listener_failure_cancels_shared_relay_and_sibling() {
    let fault = CancellationToken::new();
    let cancel = CancellationToken::new();
    let sibling_cancelled = Arc::new(AtomicBool::new(false));
    let sibling_seen = Arc::clone(&sibling_cancelled);
    let sibling_token = cancel.clone();
    let sibling = tokio::spawn(async move {
        sibling_token.cancelled().await;
        sibling_seen.store(true, Ordering::Release);
    });

    let failure = tunnel_transport::TransportError::Accept(std::io::Error::other(
        "synthetic listener failure",
    ));
    let listener =
        spawn_transport_listener(cancel.clone(), fault.clone(), async move { Err(failure) });
    assert!(listener.await.expect("listener task joined").is_err());
    timeout(Duration::from_secs(1), sibling)
        .await
        .expect("sibling observed cancellation")
        .expect("sibling task joined");
    assert!(fault.is_cancelled(), "not a planned stop");
    assert!(cancel.is_cancelled());
    assert!(sibling_cancelled.load(Ordering::Acquire));
}

#[tokio::test]
async fn listener_unexpected_exit_is_typed_and_cancels_shared_relay() {
    let fault = CancellationToken::new();
    let cancel = CancellationToken::new();
    let listener = spawn_transport_listener(cancel.clone(), fault.clone(), async { Ok(()) });
    let result = listener.await.expect("listener task joined");
    assert!(matches!(
        result,
        Err(tunnel_transport::TransportError::Http(message))
            if message == "listener stopped unexpectedly"
    ));
    assert!(fault.is_cancelled(), "not a planned stop");
    assert!(cancel.is_cancelled());
}

#[tokio::test]
async fn listener_panic_is_typed_and_cancels_shared_relay() {
    let fault = CancellationToken::new();
    let cancel = CancellationToken::new();
    let listener = spawn_transport_listener(cancel.clone(), fault.clone(), panic_listener());
    let result = listener.await.expect("listener task joined");
    assert!(matches!(
        result,
        Err(tunnel_transport::TransportError::Http(message))
            if message == "listener task panicked"
    ));
    assert!(fault.is_cancelled(), "not a planned stop");
    assert!(cancel.is_cancelled());
}

#[tokio::test]
async fn dropping_running_relay_stops_actor_and_maintenance_sender() {
    let cancel = CancellationToken::new();
    let handle = test_handle_with_cancel(cancel.clone());
    let observed = handle.clone();
    let listeners_finished = Arc::new(AtomicUsize::new(0));
    let running = RunningRelay {
        handle,
        catalog: Arc::new(MemoryCatalog::new()),
        cancel: cancel.clone(),
        stop_accepting: CancellationToken::new(),
        stop_devices: CancellationToken::new(),
        consumer_task: listener_until_cancel(cancel.clone(), Arc::clone(&listeners_finished)),
        device_task: listener_until_cancel(cancel.clone(), Arc::clone(&listeners_finished)),
        peer_task: None,
        peer_runtime: None,
        peer_diagnostics: None,
        peer_planned_cancel: None,
        peer_stop: None,
        readiness: crate::health::ReadinessChecks::default(),
        device_tcp_start: Default::default(),
        consumer_addr: "127.0.0.1:0".parse().expect("consumer address"),
        device_addr: "127.0.0.1:0".parse().expect("device address"),
        embedded: None,
    };

    drop(running);
    assert!(cancel.is_cancelled());
    timeout(Duration::from_secs(1), async {
        while listeners_finished.load(Ordering::Acquire) != 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("both listener tasks observed drop cancellation");
    timeout(Duration::from_secs(1), async {
        loop {
            if matches!(observed.snapshot().await, Err(RelayError::Shutdown)) {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("actor exits after RunningRelay drop");
}

#[tokio::test]
async fn shutdown_reports_aborted_actor_task_outcome() {
    let cancel = CancellationToken::new();
    let handle = test_handle_with_cancel(cancel);
    handle.abort_actor_task().await;

    let result = timeout(Duration::from_secs(1), handle.shutdown())
        .await
        .expect("aborted actor shutdown is bounded");
    assert!(matches!(
        result,
        Err(RelayError::Transport(message)) if message == "relay actor task failed"
    ));
}

#[tokio::test]
async fn shutdown_joins_siblings_after_first_listener_error() {
    let finished = Arc::new(AtomicUsize::new(0));
    let sibling_finished = Arc::clone(&finished);
    let peer_finished = Arc::clone(&finished);
    let consumer_error = tokio::spawn(async {
        Err::<(), tunnel_transport::TransportError>(tunnel_transport::TransportError::Accept(
            std::io::Error::other("consumer listener failed"),
        ))
    });
    let device_task = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(10)).await;
        sibling_finished.fetch_add(1, Ordering::AcqRel);
        Ok::<(), tunnel_transport::TransportError>(())
    });
    let peer_task = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(10)).await;
        peer_finished.fetch_add(1, Ordering::AcqRel);
        Err::<(), tunnel_transport::PeerTransportError>(tunnel_transport::PeerTransportError::H3(
            "peer listener failed".to_owned(),
        ))
    });
    let running = RunningRelay {
        handle: test_handle(),
        catalog: Arc::new(MemoryCatalog::new()),
        cancel: CancellationToken::new(),
        stop_accepting: CancellationToken::new(),
        stop_devices: CancellationToken::new(),
        consumer_task: consumer_error,
        device_task,
        peer_task: Some(peer_task),
        peer_runtime: None,
        peer_diagnostics: None,
        peer_planned_cancel: None,
        peer_stop: None,
        readiness: crate::health::ReadinessChecks::default(),
        device_tcp_start: Default::default(),
        consumer_addr: "127.0.0.1:0".parse().expect("consumer address"),
        device_addr: "127.0.0.1:0".parse().expect("device address"),
        embedded: None,
    };

    let result = running.shutdown().await;
    assert!(result.is_err(), "the first listener failure is reported");
    assert_eq!(finished.load(Ordering::Acquire), 2);
}

fn test_server_config() -> Arc<rustls::ServerConfig> {
    let key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).expect("lifecycle TLS key");
    let params = CertificateParams::new(vec!["localhost".to_owned()])
        .expect("lifecycle TLS certificate parameters");
    let certificate = params.self_signed(&key).expect("lifecycle TLS certificate");
    load_server_config_from_pem(
        certificate.pem().as_bytes(),
        key.serialize_pem().as_bytes(),
        None,
    )
    .expect("lifecycle TLS server config")
}

#[tokio::test]
async fn dropping_started_relay_releases_both_listener_sockets() {
    let consumer_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind lifecycle consumer listener");
    let device_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind lifecycle device listener");
    let consumer_addr = consumer_listener.local_addr().expect("consumer address");
    let device_addr = device_listener.local_addr().expect("device address");
    let tls = test_server_config();
    let running = Relay::start(
        RelayOptions::new(test_oidc()),
        Arc::new(MemoryCatalog::new()),
        consumer_listener,
        device_listener,
        tls.clone(),
        tls,
    )
    .await
    .expect("start lifecycle relay");
    let actor = running.handle.clone();

    // A successful connection to each address proves the real serve tasks
    // have taken ownership of both bound sockets before the value is dropped.
    let consumer = TcpStream::connect(consumer_addr)
        .await
        .expect("consumer listener accepts a connection");
    let device = TcpStream::connect(device_addr)
        .await
        .expect("device listener accepts a connection");
    tokio::task::yield_now().await;
    drop((consumer, device));
    drop(running);

    let shutdown = timeout(Duration::from_secs(2), actor.shutdown())
        .await
        .expect("actor and maintenance tasks stop after relay drop");
    assert!(matches!(shutdown, Ok(()) | Err(RelayError::Shutdown)));

    timeout(Duration::from_secs(2), async {
        loop {
            let consumer = TcpListener::bind(consumer_addr).await;
            let device = TcpListener::bind(device_addr).await;
            if consumer.is_ok() && device.is_ok() {
                break;
            }
            drop(consumer);
            drop(device);
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("both listener addresses become reusable after relay drop");
}

/// A stalled peer writer consumes only the unused part of the original
/// departure window, even after the actor reports that every exit went.
#[tokio::test(start_paused = true)]
async fn leaving_peer_writers_share_the_actor_deadline() {
    let catalog = HeldCatalog::new();
    let handle = test_handle_with_catalog(
        CancellationToken::new(),
        Arc::new(catalog.clone()),
        Duration::from_secs(30),
    );
    // A single idle exit leaves near the midpoint of the window. Starting
    // a fresh timeout for its writer would therefore take almost 3 seconds.
    let (_, _, _registrations) = register_live_sessions(&handle, &catalog, 1).await;
    let peers = handle.http_hop_aggregates();
    assert!(peers.responses().is_none(), "disabled by default");
    peers.track_responses();
    let writers = peers.responses().expect("enabled");
    let pending = writers.token();
    let window = Duration::from_secs(2);
    let began = tokio::time::Instant::now();
    let mut drain = Box::pin(handle.let_exits_go(window));
    tokio::select! {
        result = &mut drain => panic!("the writer is still stalled: {result:?}"),
        () = tokio::time::sleep(Duration::from_millis(500)) => {}
    }
    assert!(!writers.is_closed(), "the actor is still pacing departure");
    tokio::select! {
        result = &mut drain => panic!("the writer is still stalled: {result:?}"),
        () = tokio::time::sleep(Duration::from_millis(750)) => {}
    }
    assert!(writers.is_closed(), "the actor has finished departure");
    assert_eq!(drain.await, None);
    assert!((window..window + Duration::from_millis(10)).contains(&began.elapsed()));
    drop(pending);
    assert!(writers.is_empty());
    handle.shutdown().await.expect("stop after drain");
}

/// Waiting for the command queue must not give the actor a new first half.
#[tokio::test(start_paused = true)]
async fn leaving_peer_writers_and_exits_share_the_command_queue_wait() {
    let catalog = HeldCatalog::new();
    let handle = test_handle_with_catalog(
        CancellationToken::new(),
        Arc::new(catalog.clone()),
        Duration::from_secs(30),
    );
    let (_, _, _registrations) = register_live_sessions(&handle, &catalog, 1).await;
    let peers = handle.http_hop_aggregates();
    peers.track_responses();
    let writers = peers.responses().expect("enabled");
    let pending = writers.token();
    let window = Duration::from_secs(2);
    let full = timeout(window, handle.tx.reserve_many(handle.tx.max_capacity()))
        .await
        .expect("command queue drains")
        .expect("actor running");
    let mut drain = Box::pin(handle.let_exits_go(window));
    tokio::select! {
        biased;
        result = &mut drain => panic!("command still queued: {result:?}"),
        () = tokio::time::sleep(window / 2) => {}
    }
    assert!(!writers.is_closed());
    drop(full);
    tokio::select! {
        biased;
        result = &mut drain => panic!("writer still pending: {result:?}"),
        () = tokio::time::sleep(window / 4) => {}
    }
    assert!(
        writers.is_closed(),
        "idle exit due at the original midpoint"
    );
    drop(pending);
    let went = drain.await.expect("exit and writer finished on time");
    assert_eq!((went.idle, went.cut), (1, 0));
    handle.shutdown().await.expect("stop after drain");
}

/// Stop polling the drain while the last writer and the timer become ready.
#[tokio::test(start_paused = true)]
async fn leaving_peer_writers_must_finish_before_the_original_deadline() {
    let window = Duration::from_secs(2);
    let tick = Duration::from_millis(1);
    for release in [window - tick, window, window + tick] {
        let handle = test_handle();
        let peers = handle.http_hop_aggregates();
        peers.track_responses();
        let writers = peers.responses().expect("enabled");
        let pending = writers.token();
        let began = tokio::time::Instant::now();
        let mut drain = Box::pin(handle.let_exits_go(window));
        tokio::select! {
            biased;
            result = &mut drain => panic!("writer still pending: {result:?}"),
            () = tokio::time::sleep(window / 2) => {}
        }
        assert!(writers.is_closed());
        tokio::time::advance(release - began.elapsed()).await;
        drop(pending);
        assert!(writers.is_empty());
        assert_eq!(
            drain.await,
            (release < window).then_some(super::ExitsLetGo::default())
        );
        handle.shutdown().await.expect("stop after drain");
    }
}

/// A registration already in Redis is absent from the drain snapshot.
#[tokio::test]
async fn leaving_releases_an_owner_claim_that_finishes_after_the_drain() {
    let (catalog, tenant, device, identity) = prepared_lifecycle_catalog().await;
    catalog
        .hold_claim_after_commit
        .store(true, Ordering::Release);
    let handle = test_handle_with_catalog(
        CancellationToken::new(),
        Arc::new(catalog.clone()),
        Duration::from_secs(30),
    );
    let registering = handle.clone();
    let task = tokio::spawn(async move {
        registering
            .register_forwarded_control(
                identity,
                LIFECYCLE_SPKI.to_owned(),
                lifecycle_hello(device),
            )
            .await
    });
    timeout(Duration::from_secs(2), catalog.wait_for_claim())
        .await
        .expect("claim committed");
    assert_eq!(still_claimed(&catalog, tenant, &[device]).await, 1);
    let gone = handle.let_exits_go(Duration::from_secs(2)).await;
    assert_eq!(gone, Some(super::ExitsLetGo::default()));
    catalog
        .hold_claim_after_commit
        .store(false, Ordering::Release);
    catalog.release_claim.notify_one();
    let result = timeout(Duration::from_secs(2), task)
        .await
        .expect("bounded reply")
        .expect("registration");
    assert!(matches!(result, Err(RelayError::Shutdown)));
    // Waiting until shutdown here would mask the leak.
    assert_eq!(wait_released(&catalog, tenant, &[device]).await, 0);
    handle.shutdown().await.expect("stop after drain");
}

#[tokio::test]
async fn shutdown_releases_claim_committed_before_registration_result_delivery() {
    let (catalog, tenant_id, device_id, identity) = prepared_lifecycle_catalog().await;
    catalog
        .hold_claim_after_commit
        .store(true, Ordering::Release);
    let cancel = CancellationToken::new();
    let handle = test_handle_with_catalog(
        cancel.clone(),
        Arc::new(catalog.clone()),
        Duration::from_secs(30),
    );
    let registration_task = {
        let handle = handle.clone();
        tokio::spawn(async move {
            handle
                .register_forwarded_control(
                    identity,
                    LIFECYCLE_SPKI.to_owned(),
                    lifecycle_hello(device_id),
                )
                .await
        })
    };

    timeout(Duration::from_secs(1), catalog.wait_for_claim())
        .await
        .expect("catalog claim committed before result delivery");
    assert!(
        catalog
            .inner
            .current_owner(tenant_id, device_id, Utc::now())
            .await
            .expect("read committed lifecycle owner")
            .is_some()
    );

    // The claim future is still held after the authoritative write.  Release
    // it only after relay cancellation so its late result must either be
    // drained from the actor queue or have its exact cleanup guard dropped.
    cancel.cancel();
    catalog
        .hold_claim_after_commit
        .store(false, Ordering::Release);
    catalog.release_claim.notify_one();

    let shutdown = timeout(Duration::from_secs(2), handle.shutdown())
        .await
        .expect("registration shutdown is bounded");
    assert!(matches!(shutdown, Ok(()) | Err(RelayError::Shutdown)));
    let registration = timeout(Duration::from_secs(1), registration_task)
        .await
        .expect("registration task joined")
        .expect("registration task did not panic");
    assert!(matches!(
        registration,
        Ok(_) | Err(RelayError::Shutdown) | Err(RelayError::OwnerBusy)
    ));
    assert!(
        catalog
            .inner
            .current_owner(tenant_id, device_id, Utc::now())
            .await
            .expect("read lifecycle owner after shutdown")
            .is_none(),
        "a claim committed before cancellation must be released by its exact guard"
    );
}

/// **Task row M6-C178.** A registration task aborted mid-claim together with
/// its actor must not leave the committed claim fenced until its lease
/// expires.  The claim commits and is then held inside `claim_owner`, so the
/// task is still running when the actor is aborted; the actor's `JoinSet`
/// aborts it, and its guard, armed with the full claim request, used to be
/// dropped onto a cleanup worker that was aborted with the actor.  The guard
/// is now parked by the actor before the task starts, so the supervisor finds
/// it and releases the exact claim.  The lease is 30 s; the bound is 2 s.
#[tokio::test]
async fn an_actor_aborted_while_a_claim_is_in_flight_releases_that_claim() {
    let (catalog, tenant_id, device_id, identity) = prepared_lifecycle_catalog().await;
    catalog
        .hold_claim_after_commit
        .store(true, Ordering::Release);
    let cancel = CancellationToken::new();
    let handle = test_handle_with_catalog(
        cancel.clone(),
        Arc::new(catalog.clone()),
        Duration::from_secs(30),
    );
    let registration_task = {
        let handle = handle.clone();
        tokio::spawn(async move {
            handle
                .register_forwarded_control(
                    identity,
                    LIFECYCLE_SPKI.to_owned(),
                    lifecycle_hello(device_id),
                )
                .await
        })
    };
    timeout(Duration::from_secs(1), catalog.wait_for_claim())
        .await
        .expect("catalog claim committed while the task is still running");

    // No relay cancellation first: the actor is aborted as a panic would end
    // it, with the claim future still held inside the registration task.
    handle.abort_actor_task().await;

    let mut released = false;
    for _ in 0..200 {
        if catalog
            .inner
            .current_owner(tenant_id, device_id, Utc::now())
            .await
            .expect("read lifecycle owner")
            .is_none()
        {
            released = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    catalog.release_claim.notify_one();
    let _ = timeout(Duration::from_secs(1), registration_task).await;
    assert!(
        released,
        "a claim committed by a registration task aborted with its actor must be released, \
         not left fenced until its lease expires"
    );
}

/// Commit `count` synthetic owner claims in `catalog` and park an armed
/// guard for each in `handle`'s registry, as registrations whose results
/// were dropped would leave them (task row M6-C179).  The guards are built on
/// a dispatcher of their own: every guard is taken out of the registry
/// disarmed, so that dispatcher must never receive an item.
async fn park_committed_claims(
    handle: &RelayHandle,
    catalog: &HeldCatalog,
    count: usize,
) -> (Uuid, Vec<Uuid>, super::CleanupWorker) {
    let spare = super::CleanupWorker::spawn(Arc::new(catalog.inner.clone()));
    let (tenant, devices) =
        park_claims_with_dispatcher(handle, catalog, count, spare.dispatcher()).await;
    (tenant, devices, spare)
}

async fn park_claims_with_dispatcher(
    handle: &RelayHandle,
    catalog: &HeldCatalog,
    count: usize,
    dispatcher: super::CleanupDispatcher,
) -> (Uuid, Vec<Uuid>) {
    let tenant_id = Uuid::from_u128(0xC179_0001);
    let user_id = Uuid::from_u128(0xC179_0002);
    let device_ids: Vec<Uuid> = (0..count)
        .map(|index| Uuid::from_u128(0xC179_1000 + index as u128))
        .collect();
    let now = Utc::now();
    let fixture = CatalogFixture {
        tenants: vec![TenantRecord {
            tenant_id,
            display_name: "c179-tenant".to_owned(),
            active: true,
        }],
        users: vec![UserRecord {
            user_id,
            display_name: "C179 User".to_owned(),
        }],
        memberships: vec![MembershipRecord {
            tenant_id,
            user_id,
            role: MembershipRole::Member,
            active: true,
        }],
        devices: device_ids
            .iter()
            .map(|&device_id| FixtureDevice {
                tenant_id,
                device_id,
                owner_user_id: user_id,
                display_name: "C179 Device".to_owned(),
                active: true,
                last_seen_at: Some(now),
            })
            .collect(),
        ..CatalogFixture::default()
    };
    catalog
        .seed_fixture(&fixture)
        .await
        .expect("seed C179 catalog fixture");
    for &device_id in &device_ids {
        let claim = catalog
            .inner
            .claim_owner(&OwnerClaimRequest {
                deployment_incarnation: "c179".to_owned(),
                tenant_id,
                device_id,
                node_id: "c179-node".to_owned(),
                boot_id: "c179-boot".to_owned(),
                session_id: format!("c179-session-{device_id}"),
                lease_expires_at: Utc::now() + ChronoDuration::seconds(30),
            })
            .await
            .expect("commit a synthetic owner claim");
        let mut guard = super::OwnerClaimCleanup::new(dispatcher.clone());
        guard.arm_token(claim.token);
        // Dropping a handoff whose guard is parked leaves the guard parked.
        drop(handle.deposit_claim_for_test(guard).await);
    }
    assert_eq!(handle.parked_claims_for_test(), count);
    (tenant_id, device_ids)
}

/// Use the production dispatcher for both live owners and the parked
/// registration. A retained sender would consume the live overflow's
/// deadline before a single direct owner release could start.
#[tokio::test(start_paused = true)]
async fn close_all_releases_live_overflow_with_a_parked_worker_sender() {
    const LIVE: usize = super::CLEANUP_QUEUE_CAPACITY * 2 + 5;
    let catalog = HeldCatalog::new();
    let handle = test_handle_with_catalog(
        CancellationToken::new(),
        Arc::new(catalog.clone()),
        Duration::from_secs(30),
    );
    let (tenant, devices, _registrations) = register_live_sessions(&handle, &catalog, LIVE).await;
    let dispatcher = handle
        .mutate_for_test(|actor| actor.owner_cleanup_dispatcher().expect("live owner worker"))
        .await;
    let (parked_tenant, parked_devices) =
        park_claims_with_dispatcher(&handle, &catalog, 1, dispatcher).await;
    assert_eq!(still_claimed(&catalog, tenant, &devices).await, LIVE);
    assert_eq!(
        still_claimed(&catalog, parked_tenant, &parked_devices).await,
        1
    );

    let began = tokio::time::Instant::now();
    let result = timeout(super::CLEANUP_SHUTDOWN_TIMEOUT * 2, handle.shutdown())
        .await
        .expect("shutdown is bounded");
    assert!(
        matches!(result, Ok(()) | Err(RelayError::Shutdown)),
        "{result:?}"
    );
    assert!(
        began.elapsed() < super::CLEANUP_SHUTDOWN_TIMEOUT,
        "the parked sender prevented worker shutdown"
    );
    assert_eq!(still_claimed(&catalog, tenant, &devices).await, 0);
    assert_eq!(
        still_claimed(&catalog, parked_tenant, &parked_devices).await,
        0
    );
    assert_eq!(catalog.release_attempts.load(Ordering::Acquire), LIVE + 1);
    assert!(handle.owner_backlog.is_empty());
    assert!(
        handle
            .owner_backlog
            .counters()
            .shutdown_attempted
            .load(Ordering::Acquire)
            >= 5,
        "direct release must drain the live overflow"
    );
    assert_eq!(handle.parked_claims_for_test(), 0);
    assert!(handle.owner_release_complete());
}

/// When the queue fills on this single-thread runtime, one parked guard
/// retains a clone of the very sender the actor must close before joining
/// the worker. The healthy catalog must release all 65 exact tokens.
#[tokio::test(start_paused = true)]
async fn close_all_releases_parked_claims_on_the_actors_own_full_queue() {
    let catalog = HeldCatalog::new();
    let handle = test_handle_with_catalog(
        CancellationToken::new(),
        Arc::new(catalog.clone()),
        Duration::from_secs(30),
    );
    let dispatcher = handle
        .mutate_for_test(|actor| actor.owner_cleanup_dispatcher().expect("live owner worker"))
        .await;
    let count = super::CLEANUP_QUEUE_CAPACITY + 1;
    let (tenant, devices) = park_claims_with_dispatcher(&handle, &catalog, count, dispatcher).await;
    assert_eq!(still_claimed(&catalog, tenant, &devices).await, count);
    let began = tokio::time::Instant::now();
    let result = timeout(super::CLEANUP_SHUTDOWN_TIMEOUT * 2, handle.shutdown())
        .await
        .expect("stop is bounded");
    assert!(
        began.elapsed() < super::CLEANUP_SHUTDOWN_TIMEOUT,
        "worker waited for a parked sender"
    );
    assert!(
        matches!(result, Ok(()) | Err(RelayError::Shutdown)),
        "{result:?}"
    );
    assert_eq!(handle.parked_claims_for_test(), 0);
    assert_eq!(still_claimed(&catalog, tenant, &devices).await, 0);
    assert!(
        handle.owner_release_complete(),
        "safe to announce departure"
    );
}

#[tokio::test(start_paused = true)]
async fn close_all_preserves_the_overflow_claim_if_aborted_during_release() {
    let count = super::CLEANUP_QUEUE_CAPACITY + 1;
    let mut catalog = HeldCatalog::new();
    let entered = CancellationToken::new();
    catalog.stall_release = Some((count, entered.clone()));
    let cancel = CancellationToken::new();
    let handle = test_handle_with_catalog(
        cancel.clone(),
        Arc::new(catalog.clone()),
        Duration::from_secs(30),
    );
    let dispatcher = handle
        .mutate_for_test(|actor| actor.owner_cleanup_dispatcher().expect("live worker"))
        .await;
    let (tenant, devices) = park_claims_with_dispatcher(&handle, &catalog, count, dispatcher).await;
    cancel.cancel();
    timeout(Duration::from_secs(1), entered.cancelled())
        .await
        .expect("65th release started");
    assert_eq!(still_claimed(&catalog, tenant, &devices).await, 1);
    handle.abort_actor_task().await;
    assert_eq!(
        wait_released(&catalog, tenant, &devices).await,
        0,
        "lost overflow token"
    );
    assert_eq!(catalog.release_attempts.load(Ordering::Acquire), count + 1);
    assert_eq!(handle.parked_claims_for_test(), 0);
    assert!(
        !handle.owner_release_complete(),
        "an abort cannot announce departure"
    );
}

async fn still_claimed(catalog: &HeldCatalog, tenant_id: Uuid, device_ids: &[Uuid]) -> usize {
    let mut claimed = 0_usize;
    for &device_id in device_ids {
        if catalog
            .inner
            .current_owner(tenant_id, device_id, Utc::now())
            .await
            .expect("read C179 owner")
            .is_some()
        {
            claimed += 1;
        }
    }
    claimed
}

/// **Task row M6-C179.** `close_all` can find up to `max_devices` guards
/// parked, and the cleanup worker's queue holds `CLEANUP_QUEUE_CAPACITY`.
/// Every guard it took out of the registry and could not queue used to be
/// logged and left fenced until its lease expired.  The overflow now stays
/// parked until the worker has shut down and is then released.
/// `tokio::test` runs on one thread, so the worker cannot drain while
/// `close_all` fills its queue: without the fix exactly the guards past the
/// capacity stay claimed.  The lease is 30 s; the bound is 5 s.
#[tokio::test]
async fn close_all_releases_more_parked_claims_than_the_cleanup_queue_holds() {
    const PARKED: usize = super::CLEANUP_QUEUE_CAPACITY * 2 + 5;
    let catalog = HeldCatalog::new();
    let cancel = CancellationToken::new();
    let handle = test_handle_with_catalog(
        cancel.clone(),
        Arc::new(catalog.clone()),
        Duration::from_secs(30),
    );
    let (tenant_id, device_ids, spare) = park_committed_claims(&handle, &catalog, PARKED).await;

    cancel.cancel();
    let shutdown = timeout(Duration::from_secs(5), handle.shutdown())
        .await
        .expect("shutdown with a full cleanup queue is bounded");
    assert!(matches!(shutdown, Ok(()) | Err(RelayError::Shutdown)));
    assert_eq!(handle.parked_claims_for_test(), 0, "nothing is left parked");

    let claimed = still_claimed(&catalog, tenant_id, &device_ids).await;
    assert_eq!(
        claimed,
        0,
        "{claimed} of {PARKED} parked claims were left fenced until lease expiry \
         (cleanup queue capacity {})",
        super::CLEANUP_QUEUE_CAPACITY
    );
    assert_eq!(
        spare.dispatcher().pending.load(Ordering::Acquire),
        0,
        "a taken guard is disarmed and queues nothing itself"
    );
    spare.shutdown().await;
}

/// **Task row M6-C179, shutdown budget.** The overflow past the cleanup
/// queue is released within `close_all`'s own `CLEANUP_SHUTDOWN_TIMEOUT`,
/// shared with the worker's drain, not in a fresh deadline of the
/// supervisor's after it; otherwise an ordinary shutdown with more parked
/// guards than the queue holds could take twice that, past
/// `RunningRelay::shutdown`'s overall bound. The worker can release 64
/// together. The 69 overflow items alone need 6.9 seconds at 100 ms each.
/// Stop at five seconds with part of the overflow still fenced.
#[tokio::test(start_paused = true)]
async fn close_all_releases_the_overflow_within_one_shutdown_deadline() {
    const PARKED: usize = super::CLEANUP_QUEUE_CAPACITY * 2 + 5;
    let catalog = HeldCatalog::new();
    let cancel = CancellationToken::new();
    let handle = test_handle_with_catalog(
        cancel.clone(),
        Arc::new(catalog.clone()),
        Duration::from_secs(30),
    );
    let (tenant_id, device_ids, spare) = park_committed_claims(&handle, &catalog, PARKED).await;
    catalog.release_delay_ms.store(100, Ordering::Release);

    let started = tokio::time::Instant::now();
    cancel.cancel();
    let shutdown = timeout(Duration::from_secs(30), handle.shutdown())
        .await
        .expect("shutdown is bounded");
    let elapsed = started.elapsed();
    assert!(matches!(shutdown, Ok(()) | Err(RelayError::Shutdown)));
    assert!(
        elapsed <= super::CLEANUP_SHUTDOWN_TIMEOUT + Duration::from_millis(200),
        "the overflow release took {elapsed:?}, past the {:?} shutdown deadline",
        super::CLEANUP_SHUTDOWN_TIMEOUT
    );
    assert_eq!(handle.parked_claims_for_test(), 0, "nothing is left parked");
    catalog.release_delay_ms.store(0, Ordering::Release);
    let released = PARKED - still_claimed(&catalog, tenant_id, &device_ids).await;
    assert!(
        released > super::CLEANUP_QUEUE_CAPACITY,
        "only {released} of {PARKED} released: the overflow was not released within the deadline"
    );
    assert!(
        released < PARKED,
        "expected the shared deadline to cut off overflow"
    );
    assert!(
        !handle.owner_release_complete(),
        "incomplete release must suppress departure"
    );
    spare.shutdown().await;
}

/// Register `count` live device sessions in `catalog` through `handle`,
/// spread over users so `max_devices_per_user` (16) is never reached (task
/// row M6-C185).  Returns the tenant, the device ids and the registrations,
/// which the caller keeps alive so every session is still live at shutdown.
async fn register_live_sessions(
    handle: &RelayHandle,
    catalog: &HeldCatalog,
    count: usize,
) -> (Uuid, Vec<Uuid>, Vec<super::ControlRegistration>) {
    const PER_USER: usize = 8;
    let tenant_id = Uuid::from_u128(0xC185_0001);
    let users: Vec<Uuid> = (0..count.div_ceil(PER_USER))
        .map(|index| Uuid::from_u128(0xC185_2000 + index as u128))
        .collect();
    let device_ids: Vec<Uuid> = (0..count)
        .map(|index| Uuid::from_u128(0xC185_1000 + index as u128))
        .collect();
    let spki = |index: usize| format!("{:064x}", 0xC185_0000_u128 + index as u128);
    let now = Utc::now();
    let fixture = CatalogFixture {
        tenants: vec![TenantRecord {
            tenant_id,
            display_name: "c185-tenant".to_owned(),
            active: true,
        }],
        users: users
            .iter()
            .map(|&user_id| UserRecord {
                user_id,
                display_name: "C185 User".to_owned(),
            })
            .collect(),
        memberships: users
            .iter()
            .map(|&user_id| MembershipRecord {
                tenant_id,
                user_id,
                role: MembershipRole::Member,
                active: true,
            })
            .collect(),
        devices: device_ids
            .iter()
            .enumerate()
            .map(|(index, &device_id)| FixtureDevice {
                tenant_id,
                device_id,
                owner_user_id: users[index / PER_USER],
                display_name: "C185 Device".to_owned(),
                active: true,
                last_seen_at: Some(now),
            })
            .collect(),
        credentials: device_ids
            .iter()
            .enumerate()
            .map(|(index, &device_id)| CredentialRecord {
                tenant_id,
                device_id,
                credential_id: Uuid::from_u128(0xC185_3000 + index as u128),
                spki_fingerprint: spki(index),
                serial: Some(format!("c185-{index}")),
                not_before: now - ChronoDuration::seconds(1),
                expires_at: now + ChronoDuration::hours(1),
                revoked_at: None,
                active: true,
            })
            .collect(),
        ..CatalogFixture::default()
    };
    catalog
        .seed_fixture(&fixture)
        .await
        .expect("seed C185 catalog fixture");
    let mut registrations = Vec::with_capacity(count);
    for (index, &device_id) in device_ids.iter().enumerate() {
        let identity = catalog
            .inner
            .resolve_device(&spki(index), Utc::now())
            .await
            .expect("C185 identity lookup")
            .expect("C185 fixture identity");
        registrations.push(
            handle
                .register_forwarded_control(identity, spki(index), lifecycle_hello(device_id))
                .await
                .expect("register a live C185 session"),
        );
    }
    assert_eq!(
        still_claimed(catalog, tenant_id, &device_ids).await,
        count,
        "every live session holds its owner claim before shutdown"
    );
    (tenant_id, device_ids, registrations)
}

/// **Task row M6-C185.** `close_all` closes every live session, and each
/// close queued the session's owner token on the cleanup worker's 64-slot
/// queue with a synchronous `try_send` and no await in between.  Past 64 live
/// sessions (the default `max_devices` is 1024) the rest were refused as
/// `saturated` and left fenced until their lease expired.  `tokio::test`
/// runs on one thread, so the worker cannot drain during the loop: without
/// the fix exactly the tokens past the capacity stay claimed.  The lease is
/// 30 s; the bound is 5 s.
#[tokio::test]
async fn close_all_releases_more_live_session_owners_than_the_cleanup_queue_holds() {
    const LIVE: usize = super::CLEANUP_QUEUE_CAPACITY * 2 + 5;
    let catalog = HeldCatalog::new();
    let cancel = CancellationToken::new();
    let handle = test_handle_with_catalog(
        cancel.clone(),
        Arc::new(catalog.clone()),
        Duration::from_secs(30),
    );
    let (tenant_id, device_ids, registrations) =
        register_live_sessions(&handle, &catalog, LIVE).await;

    cancel.cancel();
    let shutdown = timeout(Duration::from_secs(5), handle.shutdown())
        .await
        .expect("shutdown with more live sessions than the cleanup queue holds is bounded");
    assert!(matches!(shutdown, Ok(()) | Err(RelayError::Shutdown)));

    let claimed = still_claimed(&catalog, tenant_id, &device_ids).await;
    assert_eq!(
        claimed,
        0,
        "{claimed} of {LIVE} live session owners were left fenced until lease expiry \
         (cleanup queue capacity {})",
        super::CLEANUP_QUEUE_CAPACITY
    );
    drop(registrations);
}

/// The worker and a refill can handle the first 128 sessions. Interrupt
/// the last direct release before mutation, when the channel is empty.
#[tokio::test(start_paused = true)]
async fn close_all_preserves_an_in_flight_live_owner_on_actor_abort() {
    const LIVE: usize = super::CLEANUP_QUEUE_CAPACITY * 2 + 5;
    let mut catalog = HeldCatalog::new();
    let entered = CancellationToken::new();
    catalog.stall_release = Some((LIVE, entered.clone()));
    let cancel = CancellationToken::new();
    let handle = test_handle_with_catalog(
        cancel.clone(),
        Arc::new(catalog.clone()),
        Duration::from_secs(30),
    );
    let (tenant, devices, _registrations) = register_live_sessions(&handle, &catalog, LIVE).await;
    cancel.cancel();
    timeout(super::CLEANUP_SHUTDOWN_TIMEOUT, entered.cancelled())
        .await
        .expect("last release started");
    assert_eq!(still_claimed(&catalog, tenant, &devices).await, 1);
    handle.abort_actor_task().await;
    assert_eq!(wait_released(&catalog, tenant, &devices).await, 0);
    assert_eq!(catalog.release_attempts.load(Ordering::Acquire), LIVE + 1);
    assert!(handle.owner_backlog.is_empty());
    assert!(
        !handle.owner_release_complete(),
        "abort cannot announce departure"
    );
}

/// A network goes and all its devices with it: every transport is dropped
/// before the actor runs once.  The relay used to have room for 64 of these
/// events and ended itself, with every other device, on the next.
#[tokio::test(start_paused = true)]
async fn more_sockets_than_one_batch_can_end_together() {
    const LOST: usize = super::TERMINAL_CLEANUP_BATCH * 3;
    let catalog = HeldCatalog::new();
    let cancel = CancellationToken::new();
    let handle = test_handle_with_catalog(
        cancel.clone(),
        Arc::new(catalog.clone()),
        Duration::from_secs(30),
    );
    let (tenant_id, device_ids, mut registrations) =
        register_live_sessions(&handle, &catalog, LOST + 1).await;
    let stays = registrations.pop().expect("one that stays");
    let guards: Vec<_> = registrations
        .iter()
        .map(|lost| handle.control_cleanup_guard(lost.key.clone(), None))
        .collect();
    drop(guards);

    for _ in 0..200 {
        if still_claimed(&catalog, tenant_id, &device_ids).await == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(still_claimed(&catalog, tenant_id, &device_ids).await, 1);
    assert!(
        handle.disconnect_control(stays.key.clone()).await,
        "the relay still serves the others"
    );
    cancel.cancel();
}

/// The queue is as long as it can be when a command comes.  The command has
/// its answer after one batch of it, not after all.
#[tokio::test]
async fn a_command_goes_before_the_second_batch_of_ended_sockets() {
    let handle = test_handle_with_catalog(
        CancellationToken::new(),
        Arc::new(HeldCatalog::new()),
        Duration::from_secs(30),
    );
    let stale = super::SessionKey {
        tenant_id: Uuid::from_u128(1),
        device_id: Uuid::from_u128(2),
        session_id: "stale".to_owned(),
        epoch: 1,
    };
    handle.snapshot().await.expect("the relay runs");
    let guards: Vec<_> = std::iter::from_fn(|| handle.terminal_cleanup.place())
        .map(|place| handle.control_cleanup_guard(stale.clone(), Some(place)))
        .collect();
    let queued = guards.len();
    // A guard that is disarmed gives its place back while it lives.
    assert!(handle.terminal_cleanup.place().is_none());
    let mut guards = guards;
    guards[0].disarm();
    let place = handle.terminal_cleanup.place().expect("given back");
    guards.push(handle.control_cleanup_guard(stale, Some(place)));
    assert!(queued > 4 * super::TERMINAL_CLEANUP_BATCH, "only {queued}");
    drop(guards);
    // The actor has not run since: this test and it share one thread.
    assert_eq!(handle.terminal_cleanup.tx.capacity(), 0);
    timeout(Duration::from_secs(10), handle.snapshot())
        .await
        .expect("a command is answered")
        .expect("snapshot");
    let read = handle.terminal_cleanup.tx.capacity();
    println!("{read} of {queued} before the answer");
    assert!(
        read <= super::TERMINAL_CLEANUP_BATCH,
        "{read} of {queued} went first"
    );
    // The rest follow, with nothing else to wake the actor.
    timeout(Duration::from_secs(10), async {
        while handle.terminal_cleanup.tx.capacity() < queued {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("every one is read");
    let _ = handle.shutdown().await;
}

/// Sockets end without a pause, and ordinary commands are answered all the
/// same.  Everything takes turns on one thread, and four tasks end a batch
/// each at every turn, so the relay finds more ended sockets than it can clear
/// away whenever it looks.  What a command waits is counted in sockets that
/// ended meanwhile, not in time, so a busy computer changes nothing.
#[tokio::test]
async fn a_command_does_not_wait_for_an_endless_row_of_ended_sockets() {
    const COMMANDS: usize = 200;
    const TASKS: u64 = 4;
    const TURN: u64 = TASKS * super::TERMINAL_CLEANUP_BATCH as u64;
    // A few turns for the question and the answer.
    const MOST: u64 = 8 * TURN;
    let cancel = CancellationToken::new();
    let handle = test_handle_with_catalog(
        cancel.clone(),
        Arc::new(HeldCatalog::new()),
        Duration::from_secs(30),
    );
    let stop = CancellationToken::new();
    let ended = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let churn: Vec<_> = (0..TASKS)
        .map(|_| {
            let (handle, stop, ended) = (handle.clone(), stop.clone(), ended.clone());
            tokio::spawn(async move {
                let stale = super::SessionKey {
                    tenant_id: Uuid::from_u128(1),
                    device_id: Uuid::from_u128(2),
                    session_id: "stale".to_owned(),
                    epoch: 1,
                };
                while !stop.is_cancelled() {
                    for _ in 0..super::TERMINAL_CLEANUP_BATCH {
                        let Some(place) = handle.terminal_cleanup.place() else {
                            break;
                        };
                        drop(handle.control_cleanup_guard(stale.clone(), Some(place)));
                        ended.fetch_add(1, Ordering::Relaxed);
                    }
                    tokio::task::yield_now().await;
                }
            })
        })
        .collect();
    while ended.load(Ordering::Relaxed) < TURN {
        tokio::task::yield_now().await;
    }

    let room = handle.terminal_cleanup.tx.max_capacity();
    let mut longest = 0;
    for command in 0..COMMANDS {
        let before = ended.load(Ordering::Relaxed);
        let answer = handle.snapshot();
        let mut answer = std::pin::pin!(answer);
        loop {
            tokio::select! {
                biased;
                snapshot = &mut answer => {
                    snapshot.expect("snapshot");
                    break;
                }
                () = tokio::task::yield_now() => {}
            }
            let meanwhile = ended.load(Ordering::Relaxed) - before;
            assert!(
                meanwhile <= MOST,
                "command {command} has no answer after {meanwhile} ended sockets"
            );
        }
        longest = longest.max(ended.load(Ordering::Relaxed) - before);
        assert!(
            handle.terminal_cleanup.tx.capacity() < room,
            "there is always one more"
        );
    }
    println!("a command waits for {longest} ended sockets at most");
    assert!(longest > 0, "sockets ended meanwhile");

    // And it stops, with the row still growing.
    let stopped = timeout(Duration::from_secs(10), handle.shutdown()).await;
    assert!(matches!(
        stopped.expect("the relay stops"),
        Ok(()) | Err(RelayError::Shutdown)
    ));
    stop.cancel();
    for task in churn {
        task.await.expect("churn");
    }
}

/// **Task row M6-C185, shutdown budget.** The live-session owners past the
/// cleanup queue are released within `close_all`'s one
/// `CLEANUP_SHUTDOWN_TIMEOUT`, shared with the worker's drain.  Each release
/// takes 60 ms of paused time: the worker's 64 take 3.84 s and the 69 left
/// over would take a further 4.14 s, so the release must stop at the 5 s
/// deadline having released more than the worker alone could.
#[tokio::test(start_paused = true)]
async fn close_all_releases_live_session_overflow_within_one_shutdown_deadline() {
    const LIVE: usize = super::CLEANUP_QUEUE_CAPACITY * 2 + 5;
    let catalog = HeldCatalog::new();
    let cancel = CancellationToken::new();
    let handle = test_handle_with_catalog(
        cancel.clone(),
        Arc::new(catalog.clone()),
        Duration::from_secs(30),
    );
    let (tenant_id, device_ids, registrations) =
        register_live_sessions(&handle, &catalog, LIVE).await;
    catalog.release_delay_ms.store(60, Ordering::Release);

    let started = tokio::time::Instant::now();
    cancel.cancel();
    let shutdown = timeout(Duration::from_secs(30), handle.shutdown())
        .await
        .expect("shutdown is bounded");
    let elapsed = started.elapsed();
    assert!(matches!(shutdown, Ok(()) | Err(RelayError::Shutdown)));
    assert!(
        elapsed <= super::CLEANUP_SHUTDOWN_TIMEOUT + Duration::from_millis(200),
        "the live-session owner release took {elapsed:?}, past the {:?} shutdown deadline",
        super::CLEANUP_SHUTDOWN_TIMEOUT
    );
    catalog.release_delay_ms.store(0, Ordering::Release);
    let released = LIVE - still_claimed(&catalog, tenant_id, &device_ids).await;
    assert!(
        released > super::CLEANUP_QUEUE_CAPACITY,
        "only {released} of {LIVE} live session owners released: the overflow was refused \
         by the full cleanup queue"
    );
    drop(registrations);
}

/// Expire every live session's owner-forget deadline so the actor's next
/// `tick` closes all of them in one pass (task row M6-C186).
async fn expire_owner_forget_deadlines(handle: &RelayHandle) {
    handle
        .tx
        .send(Command::TestMutate(Box::new(|actor| {
            let now = std::time::Instant::now();
            for session in actor.sessions.values_mut() {
                session.owner_forget_deadline.set(Some(now));
            }
        })))
        .await
        .expect("actor accepts the test mutation");
    handle
        .tx
        .send(Command::Tick)
        .await
        .expect("actor accepts a tick");
}

/// **Task row M6-C186.** The actor's `tick` closes every session whose
/// deadline has passed in one pass with no await that yields, and each close
/// queued the session's owner token on the 64-slot cleanup queue with a
/// synchronous `try_send`.  `tokio::test` runs on one thread, so the worker
/// cannot drain during the pass: every token past the capacity was refused as
/// `saturated`, and the refusal also shut the relay down.  The lease is 30 s;
/// every owner must be released within 5 s while the relay keeps running.
#[tokio::test]
async fn tick_releases_more_closed_session_owners_than_the_cleanup_queue_holds() {
    const LIVE: usize = super::CLEANUP_QUEUE_CAPACITY * 2 + 5;
    let catalog = HeldCatalog::new();
    let cancel = CancellationToken::new();
    let handle = test_handle_with_catalog(
        cancel.clone(),
        Arc::new(catalog.clone()),
        Duration::from_secs(30),
    );
    let (tenant_id, device_ids, registrations) =
        register_live_sessions(&handle, &catalog, LIVE).await;

    expire_owner_forget_deadlines(&handle).await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let claimed = loop {
        let claimed = still_claimed(&catalog, tenant_id, &device_ids).await;
        if claimed == 0 || tokio::time::Instant::now() >= deadline {
            break claimed;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_eq!(
        claimed,
        0,
        "{claimed} of {LIVE} session owners closed by one tick were left fenced until lease \
         expiry (cleanup queue capacity {})",
        super::CLEANUP_QUEUE_CAPACITY
    );
    assert!(
        !cancel.is_cancelled(),
        "closing more sessions in one tick than the cleanup queue holds shut the relay down"
    );
    cancel.cancel();
    let shutdown = timeout(Duration::from_secs(5), handle.shutdown())
        .await
        .expect("shutdown is bounded");
    assert!(matches!(shutdown, Ok(()) | Err(RelayError::Shutdown)));
    drop(registrations);
}

fn synthetic_owner(label: &str) -> OwnerToken {
    OwnerToken {
        deployment_incarnation: "c186-review".to_owned(),
        tenant_id: Uuid::from_u128(0xC186_9001),
        device_id: Uuid::from_u128(0xC186_9100),
        node_id: "node".to_owned(),
        boot_id: "boot".to_owned(),
        session_id: label.to_owned(),
        epoch: 1,
    }
}

/// Abort the supervisor with two inherited releases. Its runtime fallback
/// sees a timeout for one and a settled lookup for the other.
#[tokio::test(start_paused = true)]
async fn aborted_supervisor_counts_only_settled_owner_releases() {
    let mut catalog = HeldCatalog::new();
    let started = CancellationToken::new();
    catalog.stall_release = Some((1, started.clone()));
    let (backlog, drain) = super::OwnerBacklog::new(2);
    for label in ["timeout", "settled"] {
        backlog.push(super::OwnerCleanupItem::Token(synthetic_owner(label)));
    }
    drop(super::StrandedClaimRelease::holding(
        super::ActorCleanupState {
            claims: super::ClaimHandoffs::default(),
            backlog: drain,
        },
        &backlog,
        Arc::new(catalog.clone()),
    ));
    timeout(Duration::from_secs(1), started.cancelled())
        .await
        .expect("fallback release started");
    tokio::time::sleep(super::CLEANUP_OPERATION_TIMEOUT + Duration::from_millis(50)).await;
    assert_eq!(catalog.release_attempts.load(Ordering::Acquire), 2);
    let counters = backlog.counters();
    assert_eq!(counters.aborted_owners.load(Ordering::Acquire), 2);
    assert_eq!(
        (
            counters.stranded_released.load(Ordering::Acquire),
            counters.stranded_abandoned.load(Ordering::Acquire),
        ),
        (1, 1),
        "the first operation timed out and must not be reported as released"
    );
}

/// Seed distinct, long-lived owners so that an empty catalog after the
/// test means every exact token was handled. No relay maintenance runs.
async fn committed_owner_backlog(
    catalog: &HeldCatalog,
    count: usize,
) -> (
    Uuid,
    Vec<Uuid>,
    super::OwnerBacklog,
    super::StrandedClaimRelease,
) {
    let (mut fixture, tenant, _) = lifecycle_fixture();
    let first = fixture.devices[0].clone();
    let devices: Vec<_> = (0..count)
        .map(|index| Uuid::from_u128(0xc187_2000 + index as u128))
        .collect();
    fixture
        .devices
        .extend(devices.iter().map(|&device_id| FixtureDevice {
            device_id,
            ..first.clone()
        }));
    catalog
        .seed_fixture(&fixture)
        .await
        .expect("distinct devices");
    let (backlog, drain) = super::OwnerBacklog::new(count);
    for &device_id in &devices {
        let token = catalog
            .inner
            .claim_owner(&OwnerClaimRequest {
                deployment_incarnation: "owner-abort".into(),
                tenant_id: tenant,
                device_id,
                node_id: "owner".into(),
                boot_id: "test".into(),
                session_id: device_id.to_string(),
                lease_expires_at: Utc::now() + ChronoDuration::hours(1),
            })
            .await
            .expect("commit owner")
            .token;
        backlog.push(super::OwnerCleanupItem::Token(token));
    }
    let supervisor = super::StrandedClaimRelease::holding(
        super::ActorCleanupState {
            claims: super::ClaimHandoffs::default(),
            backlog: drain,
        },
        &backlog,
        Arc::new(catalog.clone()),
    );
    assert_eq!(still_claimed(catalog, tenant, &devices).await, count);
    (tenant, devices, backlog, supervisor)
}

#[tokio::test(start_paused = true)]
async fn aborted_supervisor_drains_nine_owners_in_two_bounded_waves() {
    interrupt_owner_cleanup(Duration::ZERO, 9).await;
}

#[tokio::test(start_paused = true)]
async fn aborted_supervisor_cannot_restart_the_cleanup_deadline() {
    interrupt_owner_cleanup(
        super::CLEANUP_SHUTDOWN_TIMEOUT - Duration::from_millis(350),
        0,
    )
    .await;
}

async fn interrupt_owner_cleanup(held_for: Duration, expected: usize) {
    const OWNERS: usize = 9;
    let catalog = HeldCatalog::new();
    let (tenant, devices, backlog, mut supervisor) =
        committed_owner_backlog(&catalog, OWNERS).await;
    catalog.release_delay_ms.store(750, Ordering::Release);
    let began = tokio::time::Instant::now();
    let mut release = Box::pin(supervisor.release());
    assert!(futures_util::poll!(release.as_mut()).is_pending());
    assert_eq!(catalog.releases_in_flight.load(Ordering::Acquire), 8);
    // Deliberately leave the original future unpolled. Even if the
    // catalog timer is ready, its mutation has not taken place.
    tokio::time::advance(held_for).await;
    drop(release);
    assert_eq!(catalog.releases_in_flight.load(Ordering::Acquire), 0);
    assert_eq!(backlog.len(), OWNERS);
    drop(supervisor);
    let counters = backlog.counters();
    assert_eq!(counters.aborted_owners.load(Ordering::Acquire), OWNERS);
    tokio::time::sleep_until(began + super::CLEANUP_SHUTDOWN_TIMEOUT + Duration::from_millis(10))
        .await;
    assert_eq!(
        (
            counters.stranded_released.load(Ordering::Acquire),
            counters.stranded_abandoned.load(Ordering::Acquire)
        ),
        (expected, OWNERS - expected),
    );
    assert_eq!(
        still_claimed(&catalog, tenant, &devices).await,
        OWNERS - expected
    );
    assert_eq!(catalog.max_releases_in_flight.load(Ordering::Acquire), 8);
    assert_eq!(catalog.releases_in_flight.load(Ordering::Acquire), 0);
    assert_eq!(
        catalog.release_attempts.load(Ordering::Acquire),
        if expected == 0 { 16 } else { 17 }
    );
}

/// The fallback has no supervisor of its own. Stop the runtime after
/// seven catalog replies and before the eighth call can mutate its owner.
#[test]
fn dropping_the_runtime_accounts_for_in_flight_fallback_owners() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .expect("cleanup runtime");
    let (catalog, backlog) = runtime.block_on(async {
        let mut catalog = HeldCatalog::new();
        let entered = CancellationToken::new();
        catalog.stall_release = Some((8, entered.clone()));
        let (tenant, devices, backlog, supervisor) = committed_owner_backlog(&catalog, 8).await;
        drop(supervisor);
        timeout(Duration::from_secs(1), async {
            entered.cancelled().await;
            while catalog.releases_in_flight.load(Ordering::Acquire) != 1 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("seven completions and one held release");
        assert_eq!(still_claimed(&catalog, tenant, &devices).await, 1);
        assert_eq!(catalog.release_attempts.load(Ordering::Acquire), 8);
        (catalog, backlog)
    });
    let counters = backlog.counters();
    let settled_before_stop = counters.stranded_released.load(Ordering::Acquire);
    drop(runtime);
    assert_eq!(catalog.releases_in_flight.load(Ordering::Acquire), 0);
    assert_eq!(counters.aborted_found.load(Ordering::Acquire), 8);
    assert_eq!(counters.aborted_owners.load(Ordering::Acquire), 8);
    assert_eq!(
        (
            settled_before_stop,
            counters.stranded_released.load(Ordering::Acquire),
            counters.stranded_abandoned.load(Ordering::Acquire),
        ),
        (7, 7, 1)
    );
}

/// A runtime being torn down can accept a spawn and never poll it.
/// Dropping the supervisor without any runtime has the same outcome.
#[test]
fn unstarted_runtime_fallback_accounts_for_known_owners() {
    for enter in [true, false] {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("cleanup runtime");
        let (catalog, backlog, supervisor) = runtime.block_on(async {
            let catalog = HeldCatalog::new();
            let (_, _, backlog, supervisor) = committed_owner_backlog(&catalog, 2).await;
            (catalog, backlog, supervisor)
        });
        {
            let _entered = enter.then(|| runtime.enter());
            drop(supervisor);
        }
        drop(runtime);
        let counters = backlog.counters();
        assert_eq!(catalog.release_attempts.load(Ordering::Acquire), 0);
        assert_eq!(counters.aborted_found.load(Ordering::Acquire), 2);
        assert_eq!(counters.stranded_released.load(Ordering::Acquire), 0);
        assert_eq!(counters.stranded_abandoned.load(Ordering::Acquire), 2);
    }
}

/// Seven completed calls must survive cancellation of the entire drain
/// while the eighth still owns its slot. Only that last owner needs retry.
#[tokio::test(start_paused = true)]
async fn aborted_supervisor_preserves_partial_owner_outcomes() {
    for supervisor_draining in [true, false] {
        let mut catalog = HeldCatalog::new();
        let stalled = CancellationToken::new();
        catalog.stall_release = Some((8, stalled.clone()));
        let (tenant, devices, backlog, mut supervisor) = committed_owner_backlog(&catalog, 8).await;
        let shared: tunnel_catalog::SharedCatalog = Arc::new(catalog.clone());
        let mut drain = Box::pin(async {
            if supervisor_draining {
                supervisor.release().await;
            } else {
                let backlog = &mut supervisor.state.as_mut().expect("inherited state").backlog;
                let deadline = backlog.release_deadline();
                super::release_backlog_until(&shared, backlog, deadline, false).await;
            }
        });
        let settled = async {
            stalled.cancelled().await;
            while backlog.len() > 1 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        };
        tokio::select! {
            () = &mut drain => panic!("last call is held"),
            result = timeout(Duration::from_secs(1), settled) => result.expect("seven retired slots"),
        }
        assert_eq!(still_claimed(&catalog, tenant, &devices).await, 1);
        drop(drain);
        let counters = backlog.counters();
        let before = counters.stranded_released.load(Ordering::Acquire);
        drop(supervisor);
        timeout(Duration::from_secs(1), async {
            while counters.stranded_released.load(Ordering::Acquire) == before {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("runtime fallback counted the eighth release");
        assert_eq!(still_claimed(&catalog, tenant, &devices).await, 0);
        assert_eq!(catalog.release_attempts.load(Ordering::Acquire), 9);
        assert_eq!(counters.aborted_owners.load(Ordering::Acquire), 1);
        let earlier = counters.shutdown_attempted.load(Ordering::Acquire);
        let inherited = counters.stranded_released.load(Ordering::Acquire);
        assert_eq!(
            (earlier, inherited),
            if supervisor_draining { (0, 8) } else { (7, 1) },
            "all eight releases counted once"
        );
        assert_eq!(counters.stranded_abandoned.load(Ordering::Acquire), 0);
        assert_eq!(counters.shutdown_abandoned.load(Ordering::Acquire), 0);
    }
}

/// Use the same exact tokens as the backlog controls but put them in
/// the parked registry as if the worker had no room for either guard.
async fn supervisor_with_parked_claims(
    catalog: &HeldCatalog,
) -> (
    Uuid,
    Vec<Uuid>,
    super::OwnerBacklog,
    super::StrandedClaimRelease,
) {
    let (tenant, devices, backlog, mut supervisor) = committed_owner_backlog(catalog, 2).await;
    let state = supervisor.state.as_mut().expect("inherited state");
    let (tx, _rx) = tokio::sync::mpsc::channel(super::CLEANUP_QUEUE_CAPACITY);
    let dispatcher =
        super::CleanupDispatcher::for_test(tx, Arc::default(), Arc::default(), backlog.clone());
    while let Some(item) = state.backlog.pop_front() {
        drop(state.claims.deposit(Some(super::OwnerClaimCleanup {
            dispatcher: dispatcher.clone(),
            item: Some(item),
        })));
    }
    state.claims.close();
    state.claims.detach_remaining_senders();
    assert_eq!(state.claims.parked(), 2);
    (tenant, devices, backlog, supervisor)
}

#[tokio::test(start_paused = true)]
async fn aborted_supervisor_retries_only_the_unsettled_parked_guard() {
    let mut catalog = HeldCatalog::new();
    let entered = CancellationToken::new();
    catalog.stall_release = Some((2, entered.clone()));
    let (tenant, devices, backlog, mut supervisor) = supervisor_with_parked_claims(&catalog).await;
    let mut release = Box::pin(supervisor.release());
    tokio::select! {
        result = &mut release => panic!("second parked release is held: {result:?}"),
        entered = timeout(Duration::from_secs(1), entered.cancelled()) => entered.expect("second parked release started"),
    }
    assert_eq!(still_claimed(&catalog, tenant, &devices).await, 1);
    drop(release);
    drop(supervisor);
    let counters = backlog.counters();
    assert_eq!(counters.aborted_found.load(Ordering::Acquire), 1);
    assert_eq!(counters.aborted_owners.load(Ordering::Acquire), 0);
    timeout(Duration::from_secs(1), async {
        while counters.stranded_released.load(Ordering::Acquire) < 2 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("both parked releases recorded across cancellation");
    assert_eq!(still_claimed(&catalog, tenant, &devices).await, 0);
    assert_eq!(catalog.release_attempts.load(Ordering::Acquire), 3);
    assert_eq!(counters.stranded_released.load(Ordering::Acquire), 2);
    assert_eq!(counters.stranded_abandoned.load(Ordering::Acquire), 0);
}

#[tokio::test(start_paused = true)]
async fn expired_owner_deadline_skips_parked_catalog_calls() {
    let catalog = HeldCatalog::new();
    let (tenant, devices, backlog, mut supervisor) = supervisor_with_parked_claims(&catalog).await;
    let deadline = supervisor
        .state
        .as_mut()
        .expect("inherited state")
        .backlog
        .release_deadline();
    tokio::time::sleep_until(deadline).await;
    assert_eq!(supervisor.release().await, (0, 2));
    drop(supervisor);
    assert_eq!(catalog.release_attempts.load(Ordering::Acquire), 0);
    assert_eq!(still_claimed(&catalog, tenant, &devices).await, 2);
    assert_eq!(
        backlog
            .counters()
            .stranded_abandoned
            .load(Ordering::Acquire),
        2
    );
    assert_eq!(backlog.counters().aborted_found.load(Ordering::Acquire), 0);
}

/// Cancel a full wave, then drain it through the supervisor. This also
/// checks that one still-queued token is neither forgotten nor duplicated.
#[tokio::test(start_paused = true)]
async fn kept_owner_release_inherits_all_eight_interrupted_calls() {
    const WAVE: usize = super::OWNER_RELEASE_CONCURRENCY;
    let catalog = HeldCatalog::new();
    let shared: tunnel_catalog::SharedCatalog = Arc::new(catalog.clone());
    let (backlog, mut drain) = super::OwnerBacklog::new(WAVE + 1);
    for index in 0..=WAVE {
        backlog.push(super::OwnerCleanupItem::Token(synthetic_owner(&format!(
            "wave-{index}"
        ))));
    }
    catalog.release_delay_ms.store(100, Ordering::Release);
    let deadline = tokio::time::Instant::now() + super::CLEANUP_SHUTDOWN_TIMEOUT;
    let mut first = Box::pin(super::release_backlog_until(
        &shared, &mut drain, deadline, false,
    ));
    assert!(futures_util::poll!(first.as_mut()).is_pending());
    assert_eq!(catalog.release_attempts.load(Ordering::Acquire), WAVE);
    drop(first);
    assert_eq!(backlog.len(), WAVE + 1, "in-flight owners lost on abort");
    let mut supervisor = super::StrandedClaimRelease::holding(
        super::ActorCleanupState {
            claims: super::ClaimHandoffs::default(),
            backlog: drain,
        },
        &backlog,
        shared,
    );
    assert_eq!(supervisor.release().await, (WAVE + 1, 0));
    assert_eq!(
        catalog.release_attempts.load(Ordering::Acquire),
        2 * WAVE + 1
    );
    assert!(backlog.is_empty() && backlog.is_sealed());
}

/// Wait up to 5 s for every one of `device_ids` to be released.
async fn wait_released(catalog: &HeldCatalog, tenant_id: Uuid, device_ids: &[Uuid]) -> usize {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let claimed = still_claimed(catalog, tenant_id, device_ids).await;
        if claimed == 0 || tokio::time::Instant::now() >= deadline {
            return claimed;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// **Task row M6-C186 (review of PR #215).** A tick closes 133 sessions and
/// keeps 69 owner tokens; with the cleanup queue full, a registration's
/// armed owner-claim guard is then dropped.  The owner-cleanup dispatcher
/// shared the terminal-cleanup overflow flag, so that refusal cancelled the
/// whole relay.  An owner-cleanup refusal must never cancel the relay, and
/// the kept owners must still all be released.
#[tokio::test]
async fn an_owner_guard_dropped_while_owners_are_kept_does_not_cancel_the_relay() {
    const LIVE: usize = super::CLEANUP_QUEUE_CAPACITY * 2 + 5;
    let catalog = HeldCatalog::new();
    let cancel = CancellationToken::new();
    let handle = test_handle_with_catalog(
        cancel.clone(),
        Arc::new(catalog.clone()),
        Duration::from_secs(30),
    );
    let (tenant_id, device_ids, registrations) =
        register_live_sessions(&handle, &catalog, LIVE).await;

    expire_owner_forget_deadlines(&handle).await;
    handle
        .tx
        .send(Command::TestMutate(Box::new(|actor| {
            let dispatcher = actor
                .owner_cleanup_dispatcher()
                .expect("cleanup dispatcher present while running");
            let filler = synthetic_owner("filler");
            while dispatcher
                .enqueue_if_room(|| Some(super::OwnerCleanupItem::Token(filler.clone())))
            {
            }
            let mut guard = super::OwnerClaimCleanup::new(dispatcher);
            guard.arm_token(synthetic_owner("guard"));
            drop(guard);
        })))
        .await
        .expect("actor accepts the test mutation");

    let claimed = wait_released(&catalog, tenant_id, &device_ids).await;
    assert!(
        !cancel.is_cancelled(),
        "an owner-cleanup refusal while owners were kept cancelled the relay"
    );
    assert_eq!(
        claimed, 0,
        "{claimed} of {LIVE} kept owners were left fenced"
    );
    cancel.cancel();
    let _ = timeout(Duration::from_secs(5), handle.shutdown())
        .await
        .expect("shutdown is bounded");
    drop(registrations);
}

/// **Task row M6-C186 (review of PR #215), cap refusal.** With the backlog
/// at its bound and the queue full, one more owner cleanup is refused: it is
/// counted (`refused_count`, the refusal the log reports; asserted through
/// the counter since M6-C189 (3)), the backlog does not grow, the owner
/// stays claimed until its lease expires, and the relay keeps running.
#[tokio::test]
async fn an_owner_cleanup_refused_at_the_backlog_cap_is_left_to_lease_expiry() {
    let catalog = HeldCatalog::new();
    let cancel = CancellationToken::new();
    let handle = test_handle_with_catalog(
        cancel.clone(),
        Arc::new(catalog.clone()),
        Duration::from_secs(30),
    );
    let (tenant_id, device_ids, registrations) = register_live_sessions(&handle, &catalog, 2).await;

    let kept_after = Arc::new(AtomicUsize::new(usize::MAX));
    let refused_device = Arc::new(std::sync::OnceLock::new());
    let refused_count = Arc::new(std::sync::OnceLock::new());
    {
        let kept_after = kept_after.clone();
        let refused_device = refused_device.clone();
        let refused_count = refused_count.clone();
        handle
            .tx
            .send(Command::TestMutate(Box::new(move |actor| {
                const CAP: usize = 2;
                let dispatcher = actor
                    .owner_cleanup_dispatcher()
                    .expect("cleanup dispatcher present while running");
                actor.owner_backlog.set_cap(CAP);
                refused_count
                    .set(dispatcher.refused_count.clone())
                    .expect("the mutation runs once");
                let filler = synthetic_owner("filler");
                while dispatcher
                    .enqueue_if_room(|| Some(super::OwnerCleanupItem::Token(filler.clone())))
                {
                }
                for index in 0..CAP {
                    dispatcher.enqueue(super::OwnerCleanupItem::Token(synthetic_owner(&format!(
                        "kept-{index}"
                    ))));
                }
                // Take one live session out without releasing it, and drop
                // its owner through an armed guard past the full backlog.
                let scope = actor
                    .sessions
                    .keys()
                    .next()
                    .cloned()
                    .expect("a live session");
                let session = actor.sessions.remove(&scope).expect("live session");
                refused_device
                    .set(session.owner.device_id)
                    .expect("the mutation runs once");
                let mut refused = super::OwnerClaimCleanup::new(dispatcher);
                refused.arm_token(session.owner.clone());
                drop(refused);
                kept_after.store(actor.owner_backlog.len(), Ordering::Release);
                drop(session);
            })))
            .await
            .expect("actor accepts the test mutation");
    }
    let snapshot_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while kept_after.load(Ordering::Acquire) == usize::MAX
        && tokio::time::Instant::now() < snapshot_deadline
    {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // Give the worker time to drain the queue and the kept items.
    tokio::time::sleep(Duration::from_millis(1_000)).await;

    assert_eq!(
        kept_after.load(Ordering::Acquire),
        2,
        "the refused cleanup grew the backlog past its cap"
    );
    assert!(
        !cancel.is_cancelled(),
        "an owner cleanup refused at the backlog cap cancelled the relay"
    );
    let refused_device = *refused_device.get().expect("the mutation ran");
    assert!(
        catalog
            .inner
            .current_owner(tenant_id, refused_device, Utc::now())
            .await
            .expect("read refused owner")
            .is_some(),
        "the refused owner was released instead of left to lease expiry"
    );
    let refused = refused_count
        .get()
        .expect("the mutation ran")
        .load(Ordering::Acquire);
    assert_eq!(refused, 1, "the refusal at the backlog cap was not counted");
    assert_eq!(device_ids.len(), 2);
    cancel.cancel();
    let _ = timeout(Duration::from_secs(5), handle.shutdown())
        .await
        .expect("shutdown is bounded");
    drop(registrations);
}

/// **Task row M6-C187 (review of PR #215).** A deadline that passes while
/// releases are in flight counts those in flight as abandoned with the ones
/// never started: 960 kept owners at 20 ms each against a 1 s deadline.
#[tokio::test(start_paused = true)]
async fn kept_owner_release_counts_releases_in_flight_at_the_deadline() {
    const KEPT: usize = 960;
    let catalog = HeldCatalog::new();
    catalog.release_delay_ms.store(20, Ordering::Release);
    let (backlog, mut drain) = super::OwnerBacklog::new(usize::MAX);
    for index in 0..KEPT {
        backlog.push(super::OwnerCleanupItem::Token(synthetic_owner(&format!(
            "in-flight-{index}"
        ))));
    }
    let shared: tunnel_catalog::SharedCatalog = Arc::new(catalog.clone());
    let counts = super::release_backlog_until(
        &shared,
        &mut drain,
        tokio::time::Instant::now() + Duration::from_millis(1_010),
        false,
    )
    .await;
    assert!(backlog.is_empty());
    assert_eq!(
        counts.settled + counts.failed + counts.abandoned,
        KEPT,
        "{} settled, {} failed and {} abandoned do not account for all {KEPT}",
        counts.settled,
        counts.failed,
        counts.abandoned
    );
    assert!(counts.settled > 0 && counts.abandoned > 0);
}

/// **Task row M6-C187 (review of PR #215).** A deadline already passed
/// abandons the whole backlog without starting a release.
#[tokio::test(start_paused = true)]
async fn kept_owner_release_past_its_deadline_starts_nothing() {
    let catalog = HeldCatalog::new();
    let (backlog, mut drain) = super::OwnerBacklog::new(usize::MAX);
    for index in 0..20 {
        backlog.push(super::OwnerCleanupItem::Token(synthetic_owner(&format!(
            "late-{index}"
        ))));
    }
    let shared: tunnel_catalog::SharedCatalog = Arc::new(catalog.clone());
    let deadline = tokio::time::Instant::now();
    tokio::time::advance(Duration::from_millis(1)).await;
    let result = super::release_backlog_until(&shared, &mut drain, deadline, false).await;
    assert_eq!(
        result,
        super::ReleaseCounts {
            settled: 0,
            failed: 0,
            abandoned: 20,
        }
    );
    assert!(backlog.is_empty());
    assert_eq!(
        catalog.max_releases_in_flight.load(Ordering::Acquire),
        0,
        "a release was started after the deadline had passed"
    );
}

/// **Task row M6-C187 (b).** Up to `max_devices` (default 1024) session
/// owners can be kept past the cleanup queue at shutdown, and a release
/// against a remote Redis takes about 20 ms.  Released one at a time, 960 of
/// them need 19.2 s against a 5 s budget; released
/// `OWNER_RELEASE_CONCURRENCY` at a time they fit, and never more than that
/// many are in flight.
#[tokio::test(start_paused = true)]
async fn kept_owner_release_is_concurrent_and_bounded() {
    const KEPT: usize = 960;
    let catalog = HeldCatalog::new();
    catalog.release_delay_ms.store(20, Ordering::Release);
    let (backlog, mut drain) = super::OwnerBacklog::new(usize::MAX);
    for index in 0..KEPT {
        backlog.push(super::OwnerCleanupItem::Token(OwnerToken {
            deployment_incarnation: "c187".to_owned(),
            tenant_id: Uuid::from_u128(0xC187_0001),
            device_id: Uuid::from_u128(0xC187_1000 + index as u128),
            node_id: "node".to_owned(),
            boot_id: "boot".to_owned(),
            session_id: format!("c187-{index}"),
            epoch: 1,
        }));
    }
    let shared: tunnel_catalog::SharedCatalog = Arc::new(catalog.clone());
    let started = tokio::time::Instant::now();
    let counts = super::release_backlog_until(
        &shared,
        &mut drain,
        started + super::CLEANUP_SHUTDOWN_TIMEOUT,
        false,
    )
    .await;
    assert_eq!(
        (counts.settled, counts.failed, counts.abandoned),
        (KEPT, 0, 0),
        "only {} of {KEPT} kept owners settled within {:?} at 20 ms each",
        counts.settled,
        super::CLEANUP_SHUTDOWN_TIMEOUT
    );
    assert!(backlog.is_empty());
    let max = catalog.max_releases_in_flight.load(Ordering::Acquire);
    assert!(
        (2..=super::OWNER_RELEASE_CONCURRENCY).contains(&max),
        "{max} releases were in flight at once; the bound is {}",
        super::OWNER_RELEASE_CONCURRENCY
    );
}

/// **Task row M6-C187 (e).** When the kept live-session owners do not fit
/// the shutdown deadline, `close_all` counts every one it leaves to lease
/// expiry, those in flight included, in its error log.  Each release here
/// outlasts `CLEANUP_OPERATION_TIMEOUT`, so the worker's drain uses the whole
/// 5 s budget and every kept owner is abandoned.
#[tokio::test(start_paused = true)]
async fn close_all_logs_the_abandoned_live_session_owner_count() {
    const LIVE: usize = super::CLEANUP_QUEUE_CAPACITY * 2 + 5;
    let catalog = HeldCatalog::new();
    let cancel = CancellationToken::new();
    let handle = test_handle_with_catalog(
        cancel.clone(),
        Arc::new(catalog.clone()),
        Duration::from_secs(30),
    );
    let (tenant_id, device_ids, registrations) =
        register_live_sessions(&handle, &catalog, LIVE).await;
    catalog.release_delay_ms.store(10_000, Ordering::Release);
    let backlog = handle.owner_backlog.clone();

    cancel.cancel();
    let shutdown = timeout(Duration::from_secs(30), handle.shutdown())
        .await
        .expect("shutdown is bounded");
    // The worker's drain outlasting the deadline is itself reported as a
    // failed shutdown; only the owner count matters here.
    drop(shutdown);
    catalog.release_delay_ms.store(0, Ordering::Release);
    assert_eq!(still_claimed(&catalog, tenant_id, &device_ids).await, LIVE);
    // The counters carry the numbers the abandoned-owner error log reports
    // (asserted through them since M6-C189 (3)).
    let kept = LIVE - super::CLEANUP_QUEUE_CAPACITY;
    let counters = backlog.counters();
    assert_eq!(
        (
            counters.shutdown_attempted.load(Ordering::Acquire),
            counters.shutdown_abandoned.load(Ordering::Acquire),
        ),
        (0, kept),
        "not all {kept} kept owners were counted as abandoned"
    );
    // E1-33: a relay that left owners to lease expiry must not announce its
    // departure, however its shutdown request was answered.
    assert!(
        !handle.owner_release_complete(),
        "abandoned owner releases were recorded as a complete release"
    );
    for answer in [Ok(()), Err(RelayError::Shutdown)] {
        assert!(!super::departure_may_be_published(
            &Ok(answer),
            handle.owner_release_complete()
        ));
    }
    drop(registrations);
}

/// **Task row E1-33.** The departure precondition.  A shutdown that released
/// every live session's owner records a complete release whether the actor
/// was asked first or cancelled first (`ClusterRelay::shutdown` used to
/// cancel first, which answers `Shutdown`), and only then may the relay
/// announce.  A typed failure, an expired deadline or an incomplete release
/// never announces.
#[tokio::test]
async fn e1_33_departure_is_announced_only_after_a_complete_owner_release() {
    for cancel_first in [false, true] {
        let catalog = HeldCatalog::new();
        let cancel = CancellationToken::new();
        let handle = test_handle_with_catalog(
            cancel.clone(),
            Arc::new(catalog.clone()),
            Duration::from_secs(30),
        );
        let (tenant_id, device_ids, registrations) =
            register_live_sessions(&handle, &catalog, 3).await;
        assert!(
            !handle.owner_release_complete(),
            "a running relay recorded a complete release"
        );
        if cancel_first {
            cancel.cancel();
            // The actor is in `close_all` before the request is sent.
            timeout(Duration::from_secs(10), handle.actor_completion.wait())
                .await
                .expect("the cancelled actor ends");
        }
        let answer = timeout(Duration::from_secs(30), handle.shutdown()).await;
        if cancel_first {
            assert!(
                matches!(answer, Ok(Err(RelayError::Shutdown))),
                "control: a cancel-first stop answers Shutdown: {answer:?}"
            );
        } else {
            assert!(matches!(answer, Ok(Ok(()))), "{answer:?}");
        }
        assert_eq!(still_claimed(&catalog, tenant_id, &device_ids).await, 0);
        assert!(
            handle.owner_release_complete(),
            "cancel_first={cancel_first}"
        );
        assert!(
            super::departure_may_be_published(&answer, handle.owner_release_complete()),
            "a complete release did not announce (cancel_first={cancel_first})"
        );
        drop(registrations);
    }
    // The table's refusing rows.
    let failed = Ok(Err(RelayError::Transport("actor failed".to_owned())));
    let expired = timeout(
        Duration::ZERO,
        std::future::pending::<Result<(), RelayError>>(),
    )
    .await;
    assert!(expired.is_err(), "control: an expired deadline");
    assert!(!super::departure_may_be_published(&failed, true));
    assert!(!super::departure_may_be_published(&expired, true));
    assert!(!super::departure_may_be_published(&Ok(Ok(())), false));
    assert!(!super::departure_may_be_published(
        &Ok(Err(RelayError::Shutdown)),
        false
    ));
}

/// E1-33 review: a relay that stops because something in it *failed* never
/// announces a departure.  The announced cases are the ones the table above
/// covers (an explicit stop, or a cancellation the actor answered by running
/// `close_all` to a complete owner release, which is how a listener failure
/// or a cleanup overflow stops the relay).  An actor that ended without
/// running `close_all` (a panic, modelled here by aborting its task, which
/// is also what an expired shutdown deadline does) answers a typed error
/// with no complete release recorded, and the peers then wait for the
/// beacon to lapse.  NOT COVERED: a real panic inside the actor loop, and a
/// maintenance task that fails on its own (no test can make either happen
/// without a fault hook); both reach the same `shutdown_result` branch.
#[tokio::test]
async fn e1_33_an_actor_that_ended_without_close_all_announces_no_departure() {
    // The actor ends as a panic ends it, with sessions live.
    let catalog = HeldCatalog::new();
    let handle = test_handle_with_catalog(
        CancellationToken::new(),
        Arc::new(catalog.clone()),
        Duration::from_secs(30),
    );
    let (_tenant_id, _device_ids, registrations) =
        register_live_sessions(&handle, &catalog, 2).await;
    handle.abort_actor_task().await;
    let answer = timeout(Duration::from_secs(5), handle.shutdown()).await;
    assert!(
        matches!(&answer, Ok(Err(RelayError::Transport(_)))),
        "control: an aborted actor answers a typed failure: {answer:?}"
    );
    assert!(
        !handle.owner_release_complete(),
        "an actor that never ran close_all recorded a complete release"
    );
    assert!(!super::departure_may_be_published(
        &answer,
        handle.owner_release_complete()
    ));
    drop(registrations);
}

/// E1-33 review: a graceful stop closes the public listening sockets before
/// it waits for the actor.  One poll of `shutdown` runs it up to its first
/// wait, which is the actor's answer; on this single-threaded runtime the
/// actor has not run yet, so nothing but `shutdown` itself can have
/// cancelled anything.  Stop-accepting is already cancelled and the shared
/// token, which the departure publication and every accepted connection
/// depend on, is not.
#[tokio::test]
async fn e1_33_shutdown_stops_accepting_before_the_actor_is_asked() {
    let cancel = CancellationToken::new();
    let stop_accepting = CancellationToken::new();
    let finished = Arc::new(AtomicUsize::new(0));
    let running = RunningRelay {
        handle: test_handle_with_cancel(cancel.clone()),
        catalog: Arc::new(MemoryCatalog::new()),
        cancel: cancel.clone(),
        stop_accepting: stop_accepting.clone(),
        stop_devices: stop_accepting.child_token(),
        consumer_task: listener_until_cancel(cancel.clone(), Arc::clone(&finished)),
        device_task: listener_until_cancel(cancel.clone(), Arc::clone(&finished)),
        peer_task: None,
        peer_runtime: None,
        peer_diagnostics: None,
        peer_planned_cancel: None,
        peer_stop: None,
        readiness: crate::health::ReadinessChecks::default(),
        device_tcp_start: Default::default(),
        consumer_addr: "127.0.0.1:0".parse().expect("consumer address"),
        device_addr: "127.0.0.1:0".parse().expect("device address"),
        embedded: None,
    };
    let mut shutdown = std::pin::pin!(running.shutdown());
    assert!(
        futures_util::poll!(shutdown.as_mut()).is_pending(),
        "control: shutdown waits for the actor"
    );
    assert!(
        stop_accepting.is_cancelled(),
        "shutdown waited for the actor with the public listeners still accepting"
    );
    assert!(
        !cancel.is_cancelled(),
        "shutdown cancelled the shared token before the actor answered"
    );
    timeout(Duration::from_secs(5), shutdown)
        .await
        .expect("shutdown deadline")
        .expect("clean shutdown");
    assert!(cancel.is_cancelled());
}

/// E1-33 review: the stop-accepting token reaches both real public
/// listeners.  Cancelling it alone closes the two listening sockets (the
/// operating system refuses a new connection) while the relay runs on: the
/// shared token is live and the actor still answers.
#[tokio::test]
async fn e1_33_stop_accepting_closes_both_public_listening_sockets() {
    let consumer_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind consumer listener");
    let device_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind device listener");
    let consumer_addr = consumer_listener.local_addr().expect("consumer address");
    let device_addr = device_listener.local_addr().expect("device address");
    let tls = test_server_config();
    let running = Relay::start(
        RelayOptions::new(test_oidc()),
        Arc::new(MemoryCatalog::new()),
        consumer_listener,
        device_listener,
        tls.clone(),
        tls,
    )
    .await
    .expect("start relay");
    for address in [consumer_addr, device_addr] {
        TcpStream::connect(address)
            .await
            .expect("control: the listener accepts before the stop");
    }

    running.stop_accepting.cancel();
    for (role, address) in [("consumer", consumer_addr), ("device", device_addr)] {
        // A connection that reached the listen backlog as the socket closed
        // is reset; from then on the operating system refuses.
        timeout(Duration::from_secs(2), async {
            loop {
                match TcpStream::connect(address).await {
                    Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => break,
                    _ => tokio::time::sleep(Duration::from_millis(5)).await,
                }
            }
        })
        .await
        .unwrap_or_else(|_| panic!("the {role} listening socket was open after stop-accepting"));
    }
    assert!(
        !running.cancel.is_cancelled(),
        "stop-accepting cancelled the relay"
    );
    assert!(
        !running.consumer_task.is_finished() && !running.device_task.is_finished(),
        "a listener task ended on stop-accepting; the relay treats that as a failure"
    );
    timeout(Duration::from_secs(5), running.shutdown())
        .await
        .expect("shutdown deadline")
        .expect("clean shutdown after stop-accepting");
}

/// **Red first (task row M6-C189 (2)).** The cleanup worker wakes the actor
/// after each release while owners are kept, so the backlog refills the
/// queue as the worker drains it, not once per maintenance tick.  The queue
/// is full behind one 100 ms release and one owner is kept; it must reach the
/// queue when that release completes, well before the next tick
/// (`MAINTENANCE_TICK`, 500 ms).  Paused time on one thread makes the timing
/// exact; no command reaches the actor meanwhile, so only the worker's
/// signal (or a tick) can offer the kept owner.
#[tokio::test(start_paused = true)]
async fn the_worker_wakes_the_actor_to_refill_the_queue_between_ticks() {
    const RELEASE_MS: u64 = 100;
    let catalog = HeldCatalog::new();
    catalog
        .release_delay_ms
        .store(RELEASE_MS, Ordering::Release);
    let cancel = CancellationToken::new();
    let handle = test_handle_with_catalog(
        cancel.clone(),
        Arc::new(catalog.clone()),
        Duration::from_secs(30),
    );
    let backlog = handle.owner_backlog.clone();
    let fill = || {
        Command::TestMutate(Box::new(|actor| {
            let dispatcher = actor
                .owner_cleanup_dispatcher()
                .expect("cleanup dispatcher present while running");
            let filler = synthetic_owner("filler");
            while dispatcher
                .enqueue_if_room(|| Some(super::OwnerCleanupItem::Token(filler.clone())))
            {
            }
        }))
    };
    // Fill the queue, let the worker take the first filler into its 100 ms
    // release, then top the queue up again and keep one owner behind it.
    handle
        .tx
        .send(fill())
        .await
        .expect("actor accepts the fill");
    tokio::time::sleep(Duration::from_millis(1)).await;
    let kept_at = Arc::new(std::sync::OnceLock::new());
    {
        let kept_at = kept_at.clone();
        handle
            .tx
            .send(Command::TestMutate(Box::new(move |actor| {
                let dispatcher = actor
                    .owner_cleanup_dispatcher()
                    .expect("cleanup dispatcher present while running");
                let filler = synthetic_owner("filler");
                while dispatcher
                    .enqueue_if_room(|| Some(super::OwnerCleanupItem::Token(filler.clone())))
                {
                }
                dispatcher.enqueue(super::OwnerCleanupItem::Token(synthetic_owner("kept")));
                kept_at
                    .set((tokio::time::Instant::now(), actor.owner_backlog.len()))
                    .expect("the mutation runs once");
            })))
            .await
            .expect("actor accepts the test mutation");
    }
    let (kept_at, kept) = loop {
        if let Some(kept) = kept_at.get() {
            break *kept;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    };
    assert_eq!(kept, 1, "the owner was not kept behind the full queue");
    let give_up = kept_at + super::MAINTENANCE_TICK * 4;
    while !backlog.is_empty() && tokio::time::Instant::now() < give_up {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    let refilled_after = tokio::time::Instant::now() - kept_at;
    assert!(backlog.is_empty(), "the kept owner never reached the queue");
    assert!(
        refilled_after <= Duration::from_millis(RELEASE_MS + 10),
        "the kept owner reached the queue {refilled_after:?} after it was kept; the worker's \
         release completed after {RELEASE_MS} ms, and the next maintenance tick is up to {:?} away",
        super::MAINTENANCE_TICK
    );
    catalog.release_delay_ms.store(0, Ordering::Release);
    cancel.cancel();
    let _ = timeout(Duration::from_secs(30), handle.shutdown())
        .await
        .expect("shutdown is bounded");
}

#[tokio::test]
async fn shutdown_joins_inflight_owner_renewal_before_cleanup_worker() {
    let (catalog, tenant_id, device_id, identity) = prepared_lifecycle_catalog().await;
    catalog.hold_renew.store(true, Ordering::Release);
    let cancel = CancellationToken::new();
    let handle = test_handle_with_catalog(
        cancel.clone(),
        Arc::new(catalog.clone()),
        Duration::from_secs(6),
    );
    let _registration = handle
        .register_forwarded_control(
            identity,
            LIFECYCLE_SPKI.to_owned(),
            lifecycle_hello(device_id),
        )
        .await
        .expect("register lifecycle device before renewal");

    timeout(Duration::from_secs(4), catalog.wait_for_renewal())
        .await
        .expect("maintenance renewal entered the held catalog call");

    cancel.cancel();
    let shutdown_task = {
        let handle = handle.clone();
        tokio::spawn(async move { handle.shutdown().await })
    };
    // Let close_all begin while renew_owner is still awaiting the gate.  The
    // release then exercises the cancellation-aware result send and the
    // session's exact owner cleanup before the worker is joined.
    tokio::time::sleep(Duration::from_millis(20)).await;
    catalog.hold_renew.store(false, Ordering::Release);
    catalog.release_renew.notify_one();

    let shutdown = timeout(Duration::from_secs(2), shutdown_task)
        .await
        .expect("held renewal shutdown is bounded")
        .expect("shutdown task did not panic");
    assert!(matches!(shutdown, Ok(()) | Err(RelayError::Shutdown)));
    assert!(
        catalog
            .inner
            .current_owner(tenant_id, device_id, Utc::now())
            .await
            .expect("read lifecycle owner after renewal shutdown")
            .is_none(),
        "session cleanup must release the owner before the cleanup worker joins"
    );
}

#[tokio::test]
async fn background_registration_panic_is_reported_by_shutdown() {
    let (catalog, tenant_id, device_id, identity) = prepared_lifecycle_catalog().await;
    catalog.panic_on_claim.store(true, Ordering::Release);
    let cancel = CancellationToken::new();
    let handle =
        test_handle_with_catalog(cancel, Arc::new(catalog.clone()), Duration::from_secs(30));

    let registration = timeout(
        Duration::from_secs(2),
        handle.register_forwarded_control(
            identity,
            LIFECYCLE_SPKI.to_owned(),
            lifecycle_hello(device_id),
        ),
    )
    .await
    .expect("background panic registration is bounded");
    assert!(matches!(registration, Err(RelayError::Shutdown)));

    let shutdown = timeout(Duration::from_secs(2), handle.shutdown())
        .await
        .expect("background panic shutdown is bounded");
    assert!(matches!(
        shutdown,
        Err(RelayError::Transport(message))
            if message == "relay background task shutdown failed"
    ));
    assert!(
        catalog
            .inner
            .current_owner(tenant_id, device_id, Utc::now())
            .await
            .expect("read lifecycle owner after panic")
            .is_none(),
        "a registration panic must not leave an owner claim behind"
    );
}

/// M7-C71 regression.
///
/// A consumer close that races relay shutdown must still reach the device
/// carrier as a FIN, and it must reach it *before* the carrier `Close` that
/// tears the session down.  Both halves of the recorded design are on this
/// path: the `CloseEchoStream` command is deliberately queued behind the
/// `Shutdown` command, so it can only be observed by the shutdown drain, and
/// the drain must complete it rather than discard it.
///
/// The device carrier receiver is held and never polled, which is the unit
/// stand-in for a device socket whose writer has not yet drained.  This
/// proves the FIN reaches the writer's queue ahead of the close; it does
/// **not** prove the peer read it, which no unit test can show.
#[tokio::test]
async fn shutdown_drain_flushes_a_racing_stream_fin_before_the_device_close() {
    let (catalog, tenant_id, device_id, identity) = prepared_lifecycle_catalog().await;
    let user_id = Uuid::from_u128(111);
    let service_id = Uuid::from_u128(151);
    let cancel = CancellationToken::new();
    let handle = test_handle_with_catalog(
        cancel.clone(),
        Arc::new(catalog.clone()),
        Duration::from_secs(30),
    );

    let mut hello = lifecycle_hello(device_id);
    // The ordered-stream profile is what admits an echo stream at all.
    hello
        .features
        .push(crate::wire::ORDERED_ROTATION_FEATURE.to_owned());
    let mut control = handle
        .register_forwarded_control(identity.clone(), LIFECYCLE_SPKI.to_owned(), hello)
        .await
        .expect("register lifecycle device");
    let key = control.key.clone();
    let ticket =
        match serde_json::from_str::<ControlMessage>(&control.welcome).expect("WELCOME decodes") {
            ControlMessage::Welcome(welcome) => welcome.attachment_ticket,
            other => panic!("registration returned {other:?} instead of a WELCOME"),
        };

    // Registration advanced the owner epoch, so the carrier must attach with
    // the identity as the catalog holds it now.
    let attached_identity = catalog.identity(Utc::now()).await;
    let data = handle
        .attach_forwarded_data(attached_identity, LIFECYCLE_SPKI.to_owned(), ticket)
        .await
        .expect("attach lifecycle device carrier");
    // Deliberately never polled: the queued frames stay observable in order.
    let mut carrier_rx = data.rx;

    let now = Utc::now();
    let consumer = AuthenticatedConsumer {
        tenant_id,
        principal_id: user_id,
    };
    let grant = GrantSnapshot {
        tenant_id,
        principal_id: user_id,
        device_id,
        service_id,
        revision: 1,
        permissions: PermissionSet {
            operations: BTreeSet::from([crate::ECHO_OPERATION.to_owned()]),
        },
        constraints: serde_json::json!({}),
        valid_until: now + ChronoDuration::minutes(5),
        read_started_at: now,
    };
    let registration = handle
        .open_echo_stream(
            consumer,
            device_id,
            service_id,
            grant,
            now + ChronoDuration::minutes(5),
        )
        .await
        .expect("open lifecycle echo stream");
    registration.claim_admission();
    let stream_id = registration.stream_id;
    let operation_id = registration.operation_id.clone();

    // Admit the stream: an OPEN the connector has not acknowledged defers its
    // terminal instead of emitting a FIN, so the race under test needs a real
    // admitted stream.
    let open_message_id = loop {
        let Some(ControlOutbound::Text(mut text)) =
            timeout(Duration::from_secs(2), control.rx.recv())
                .await
                .expect("stream OPEN was queued")
        else {
            panic!("control carrier closed before the stream OPEN");
        };
        let message: ControlMessage =
            serde_json::from_slice(text.as_bytes()).expect("control message decodes");
        text.release();
        if matches!(message, ControlMessage::Open(_)) {
            break message.message_id().to_owned();
        }
    };
    handle
        .inbound_control(
            key.clone(),
            ControlMessage::Opened(Opened::new(
                "lifecycle-opened",
                open_message_id,
                key.session_id.clone(),
                key.epoch,
                stream_id,
                operation_id.clone(),
                crate::wire::M2_INITIAL_WINDOW_BYTES as u64,
                crate::wire::M2_INITIAL_WINDOW_BYTES as u64,
            )),
        )
        .await
        .expect("admit the lifecycle stream");

    // Reserve both queue slots first, then push Shutdown and the close
    // back-to-back with no await between them.  That makes the ordering
    // exact: the actor leaves its command loop on the Shutdown and can only
    // ever see the close from the shutdown drain.
    let shutdown_permit = handle.tx.reserve().await.expect("reserve shutdown slot");
    let close_permit = handle.tx.reserve().await.expect("reserve close slot");
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let (close_tx, close_rx) = tokio::sync::oneshot::channel();
    shutdown_permit.send(Command::Shutdown(shutdown_tx));
    close_permit.send(Command::CloseEchoStream {
        key: key.clone(),
        stream_id,
        operation_id,
        cause: None,
        peer_admission: Default::default(),
        response: close_tx,
    });

    let shutdown = timeout(Duration::from_secs(5), handle.shutdown())
        .await
        .expect("relay shutdown is bounded");
    assert!(matches!(shutdown, Ok(()) | Err(RelayError::Shutdown)));
    assert!(
        shutdown_rx.await.is_ok(),
        "the queued shutdown command is answered"
    );

    let mut drained = Vec::new();
    while let Ok(item) = carrier_rx.try_recv() {
        match item {
            DataOutbound::Binary(mut bytes) => {
                let frame = tunnel_protocol::frame::decode(bytes.as_slice())
                    .expect("device carrier frame decodes");
                bytes.release();
                drained.push(format!("{:?}", frame.kind));
            }
            DataOutbound::Barrier(done) => {
                let _ = done.send(());
                drained.push("Barrier".to_owned());
            }
            DataOutbound::Close => drained.push("Close".to_owned()),
        }
    }
    let fin = drained
        .iter()
        .position(|entry| entry == &format!("{:?}", FrameKind::Fin));
    let close = drained.iter().position(|entry| entry == "Close");
    assert!(
        matches!((fin, close), (Some(fin), Some(close)) if fin < close),
        "the device carrier must observe the stream FIN before the carrier close, drained {drained:?}"
    );
    assert_eq!(
        close_rx.await,
        Ok(true),
        "the racing close is answered by the shutdown drain"
    );
}

/// Task rows M6-C182 / M6-C183: every device and tenant share one relay
/// actor, so its load must be observable without a payload.  Each handled
/// command is counted and its handling time accumulated; reading the
/// counters does not go through the actor.
#[tokio::test]
async fn m6c183_actor_load_counts_every_handled_command() {
    let handle = test_handle();
    let before = handle.actor_load();
    assert_eq!(before.queue_depth, 0);
    assert!(before.queue_capacity >= 32, "{before:?}");
    for _ in 0..3 {
        handle.snapshot().await.expect("snapshot");
    }
    let after = handle.actor_load();
    // Three snapshots, plus any maintenance ticks handled meanwhile.
    assert!(
        after.commands >= before.commands + 3,
        "commands {before:?} -> {after:?}"
    );
    // Handling a command takes a nonzero wall time, so the timed total
    // must strictly increase (nanosecond resolution).
    assert!(
        after.busy_nanos > before.busy_nanos,
        "busy time {before:?} -> {after:?}"
    );
    handle.shutdown().await.expect("shutdown");
}

/// Task row E1-34 (second review, L4).  Installing the device data route's
/// readiness reader cannot be refused by a busy actor.  It used to be a
/// `try_send` on the bounded command queue with a warning on failure, so a
/// router built while the queue was full silently lost the deferral.  Here
/// the actor is held inside one command and the queue is filled to its
/// bound; the reader is installed regardless, and the actor reads it once it
/// runs again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e134_the_readiness_reader_is_installed_while_the_command_queue_is_full() {
    let handle = test_handle();
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    handle
        .tx
        .send(Command::TestMutate(Box::new(move |_| {
            let _ = entered_tx.send(());
            let _ = release_rx.recv();
        })))
        .await
        .expect("the actor accepts the holding command");
    entered_rx.await.expect("the actor is inside the command");
    let mut queued = 0_usize;
    while handle.tx.try_send(Command::Tick).is_ok() {
        queued += 1;
        assert!(queued <= 1 << 20, "the command queue is bounded");
    }
    assert!(queued > 0);
    assert!(
        handle.tx.try_send(Command::Tick).is_err(),
        "the command queue is full"
    );

    handle.install_candidate_attach_readiness(Arc::new(|| false));

    release_tx.send(()).expect("the actor is still held");
    assert_eq!(
        timeout(
            Duration::from_secs(10),
            handle.candidate_attach_reading_for_test()
        )
        .await
        .expect("the actor drains its queue"),
        Some(false),
        "the actor reads the reader that was installed while its queue was full"
    );
    let _ = handle.shutdown().await;
}

/// Register one device and return its decoded WELCOME.
async fn welcome_for(hello: tunnel_protocol::Hello) -> tunnel_protocol::Welcome {
    welcome_with_body_zstd(false, hello).await.0
}

/// As [`welcome_for`], with the relay's own switch, and with the count for
/// each outcome of the decision.
async fn welcome_with_body_zstd(
    enabled: bool,
    hello: tunnel_protocol::Hello,
) -> (tunnel_protocol::Welcome, [u64; 5]) {
    let (catalog, _tenant_id, _device_id, identity) = prepared_lifecycle_catalog().await;
    let mut options = RelayOptions::new(test_oidc());
    options.shutdown = CancellationToken::new();
    options.owner_lease = Duration::from_secs(30);
    options.limits.http_body_zstd = enabled;
    let handle = RelayHandle::spawn(options, Arc::new(catalog));
    let control = handle
        .register_forwarded_control(identity, LIFECYCLE_SPKI.to_owned(), hello)
        .await
        .expect("register lifecycle device");
    let welcome =
        match serde_json::from_str::<ControlMessage>(&control.welcome).expect("WELCOME decodes") {
            ControlMessage::Welcome(welcome) => welcome,
            other => panic!("registration returned {other:?} instead of a WELCOME"),
        };
    let outcomes = handle
        .http_forward_diagnostics()
        .body_zstd()
        .totals()
        .sessions;
    let _ = handle.shutdown().await;
    (welcome, outcomes)
}

/// WELCOME lists the feature only when this relay's switch is on and an exit
/// with ordered streams offered it exactly once. Otherwise it is the WELCOME
/// that exit always got.
#[tokio::test]
async fn body_zstd_is_selected_only_when_both_sides_offer_it_once() {
    use crate::body_zstd::SessionOutcome::{
        self, NoRotation, NotOffered, OfferedTwice, RelayOff, Selected,
    };
    let feature = tunnel_protocol::HTTP_BODY_ZSTD_FEATURE;
    let (_, _, device_id) = lifecycle_fixture();
    for (enabled, rotation, offers, expected) in [
        (true, true, 1, Selected),
        (true, true, 0, NotOffered),
        (true, true, 2, OfferedTwice),
        (true, false, 1, NoRotation),
        (false, true, 1, RelayOff),
        (false, true, 0, RelayOff),
    ] {
        let mut hello = lifecycle_hello(device_id);
        if rotation {
            hello
                .features
                .push(crate::wire::ORDERED_ROTATION_FEATURE.to_owned());
        }
        let plain = welcome_for(hello.clone()).await;
        hello
            .features
            .extend(std::iter::repeat_n(feature.to_owned(), offers));
        let (welcome, outcomes) = welcome_with_body_zstd(enabled, hello).await;
        let mut features = plain.supported_features;
        if expected == Selected {
            features.push(feature.to_owned());
        }
        assert_eq!(welcome.supported_features, features, "{expected:?}");
        assert_eq!(
            outcomes,
            SessionOutcome::ALL.map(|outcome| u64::from(outcome == expected)),
            "{expected:?}"
        );
    }
}

/// E1-41/E1-51, both directions of an upgrade.  The owner lists
/// `rotate-candidate-failed-v1` in WELCOME only for a connector whose HELLO
/// named it, and only on the ordered-rotation profile.  A connector that
/// does not know the feature gets the feature list it always got, so the
/// WELCOME an older connector receives is unchanged; and a newer connector
/// facing an owner that does not list it never sends the message (the
/// connector's half is `tunnel-exit-node`'s
/// `a_connector_does_not_report_to_an_owner_that_did_not_list_the_feature`).
#[tokio::test]
async fn the_candidate_failed_feature_is_listed_only_for_a_connector_that_named_it() {
    let feature = tunnel_protocol::ROTATE_CANDIDATE_FAILED_FEATURE;
    let (_, _, device_id) = lifecycle_fixture();
    let ordered = || {
        let mut hello = lifecycle_hello(device_id);
        hello
            .features
            .push(crate::wire::ORDERED_ROTATION_FEATURE.to_owned());
        hello
    };

    let older = welcome_for(ordered()).await;
    assert_eq!(
        older.supported_features,
        [
            crate::wire::M1_PROFILE_FEATURE,
            "authorization-challenge",
            "echo",
            crate::wire::ORDERED_ROTATION_FEATURE,
        ],
        "the WELCOME of a connector that did not name the feature is unchanged"
    );

    let mut newer_hello = ordered();
    newer_hello.features.push(feature.to_owned());
    let newer = welcome_for(newer_hello).await;
    assert_eq!(
        newer.supported_features.last().map(String::as_str),
        Some(feature)
    );
    assert_eq!(
        newer.supported_features[..newer.supported_features.len() - 1],
        older.supported_features[..],
        "naming the feature adds exactly that feature"
    );

    // Without ordered rotation there is no rotation to report on.
    let mut m1_hello = lifecycle_hello(device_id);
    m1_hello.features.push(feature.to_owned());
    let m1 = welcome_for(m1_hello).await;
    assert!(!m1.supported_features.iter().any(|listed| listed == feature));
}

/// The message itself, on a registered session through the real command
/// loop.  A connector that negotiated it may send it at any time: with no
/// rotation in flight it is late, counted and ignored, and the session
/// lives.  A connector that did not negotiate it is closed.
#[tokio::test]
async fn a_candidate_failed_report_is_ignored_when_late_and_fatal_when_unnegotiated() {
    let feature = tunnel_protocol::ROTATE_CANDIDATE_FAILED_FEATURE;
    for negotiated in [true, false] {
        let (catalog, _tenant_id, device_id, identity) = prepared_lifecycle_catalog().await;
        let handle = test_handle_with_catalog(
            CancellationToken::new(),
            Arc::new(catalog),
            Duration::from_secs(30),
        );
        let mut hello = lifecycle_hello(device_id);
        hello
            .features
            .push(crate::wire::ORDERED_ROTATION_FEATURE.to_owned());
        if negotiated {
            hello.features.push(feature.to_owned());
        }
        let mut control = handle
            .register_forwarded_control(identity, LIFECYCLE_SPKI.to_owned(), hello)
            .await
            .expect("register lifecycle device");
        let key = control.key.clone();
        let report = ControlMessage::RotateCandidateFailed(
            tunnel_protocol::rotation_control::RotateCandidateFailed {
                message_id: "late-report".to_owned(),
                attempt: tunnel_protocol::rotation_control::RotationAttemptIdentity::new(
                    key.session_id.clone(),
                    key.epoch,
                    "owner",
                    "no-such-rotation",
                    1,
                    2,
                    "old-connection",
                    "candidate-connection",
                ),
                reason: "dial_failed".to_owned(),
            },
        );
        handle
            .inbound_control(key.clone(), report)
            .await
            .expect("the command is accepted");
        let snapshot = handle.snapshot().await.expect("snapshot");
        let live = snapshot
            .sessions
            .iter()
            .any(|session| session.session_id == key.session_id);
        let closed = matches!(control.rx.try_recv(), Ok(ControlOutbound::Close));
        if negotiated {
            assert!(live && !closed, "a late report must not end the session");
            assert_eq!(snapshot.candidate_failure_reports.accepted, 0);
            assert_eq!(snapshot.candidate_failure_reports.ignored, 1);
        } else {
            assert!(
                !live,
                "an unnegotiated report must end the session (closed={closed})"
            );
            assert_eq!(snapshot.candidate_failure_reports.ignored, 0);
        }
        let _ = handle.shutdown().await;
    }
}

/// A node boot fence identity for the M6-C40 lifecycle tests below.
fn c40_boot(boot_id: &str) -> tunnel_catalog::RelayBeacon {
    tunnel_catalog::RelayBeacon {
        deployment_incarnation: "c40-lifecycle".to_owned(),
        node_id: "relay-a".to_owned(),
        boot_id: boot_id.to_owned(),
    }
}

async fn c40_start(
    catalog: &MemoryCatalog,
    boot_id: &str,
    listener_options: crate::ListenerSocketOptions,
) -> Result<RunningRelay, RelayError> {
    c40_start_on(Arc::new(catalog.clone()), boot_id, listener_options).await
}

async fn c40_start_on(
    catalog: tunnel_catalog::SharedCatalog,
    boot_id: &str,
    listener_options: crate::ListenerSocketOptions,
) -> Result<RunningRelay, RelayError> {
    let consumer_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind consumer listener");
    let device_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind device listener");
    let tls = test_server_config();
    let mut options = RelayOptions::new(test_oidc());
    let identity = c40_boot(boot_id);
    options.deployment_incarnation = identity.deployment_incarnation;
    options.node_id = identity.node_id;
    options.boot_id = identity.boot_id;
    Relay::start_with_listener_options(
        options,
        catalog,
        consumer_listener,
        device_listener,
        tls.clone(),
        tls,
        listener_options,
    )
    .await
}

/// Whether a node fence exists that names `boot_id`: another boot reads
/// `fenced`, and a third value would not be `boot_id`'s to delete.
async fn c40_fence_names(catalog: &MemoryCatalog, boot_id: &str) -> bool {
    catalog
        .read_node_fence(&c40_boot("some-other-boot"))
        .await
        .expect("fence read")
        == tunnel_catalog::NodeFenceState::Fenced
        && catalog
            .read_node_fence(&c40_boot(boot_id))
            .await
            .expect("fence read")
            == tunnel_catalog::NodeFenceState::Held
}

async fn c40_no_fence(catalog: &MemoryCatalog) -> bool {
    catalog
        .read_node_fence(&c40_boot("some-other-boot"))
        .await
        .expect("fence read")
        == tunnel_catalog::NodeFenceState::Held
}

/// Task row M6-C40: a relay started with `node_boot_fence` holds its node's
/// fence while it runs and deletes it when it stops in order, so a process
/// of the node it fenced is free at its next check instead of after the
/// fence's lifetime.  It deletes only its own: stopped after a successor
/// took the fence, it leaves the successor's in place.
#[tokio::test]
async fn m6c40_a_graceful_stop_gives_the_node_fence_back_but_never_a_successors() {
    let catalog = MemoryCatalog::new();
    let options = || crate::ListenerSocketOptions {
        node_boot_fence: true,
        ..crate::ListenerSocketOptions::default()
    };
    let running = c40_start(&catalog, "boot-1", options())
        .await
        .expect("start");
    assert!(running.handle.node_fence().takes_fence());
    assert!(c40_fence_names(&catalog, "boot-1").await);
    running.shutdown().await.expect("orderly shutdown");
    assert!(
        c40_no_fence(&catalog).await,
        "a relay that stopped in order left its node fence behind"
    );

    let first = c40_start(&catalog, "boot-2", options())
        .await
        .expect("start");
    let second = c40_start(&catalog, "boot-3", options())
        .await
        .expect("start");
    assert!(c40_fence_names(&catalog, "boot-3").await);
    first.shutdown().await.expect("orderly shutdown");
    assert!(
        c40_fence_names(&catalog, "boot-3").await,
        "a stopping relay deleted its successor's fence"
    );
    second.shutdown().await.expect("orderly shutdown");
    assert!(c40_no_fence(&catalog).await);
}

/// Task row M6-C40: a start that fails after the fence was taken gives it
/// back.  Otherwise a serving relay of the node, fenced by a process that
/// never ran, would wait out the fence's lifetime.
#[tokio::test]
async fn m6c40_a_start_that_fails_after_taking_the_node_fence_leaves_none() {
    let catalog = MemoryCatalog::new();
    let failed = c40_start(
        &catalog,
        "boot-1",
        crate::ListenerSocketOptions {
            node_boot_fence: true,
            fail_start_after_node_fence: true,
            ..crate::ListenerSocketOptions::default()
        },
    )
    .await;
    assert!(
        matches!(&failed, Err(RelayError::Config(message)) if message.starts_with("test:")),
        "the seam did not fail the start"
    );
    assert!(
        c40_no_fence(&catalog).await,
        "a failed start left its node fence behind"
    );
}

/// Task row M6-C40 (review item 2): a relay started without
/// `node_boot_fence` writes no fence, but the catalog still refuses its
/// owner writes while another process of its node holds one, and the relay
/// latches on that refusal.  Its readiness must say so: it reports not
/// ready while latched, and ready again once the holder's fence is gone --
/// found by a read, with no fence written.
#[tokio::test]
async fn m6c40_a_relay_that_takes_no_fence_is_not_ready_while_another_process_fences_it() {
    let catalog = MemoryCatalog::new();
    let shared: tunnel_catalog::SharedCatalog = Arc::new(catalog.clone());
    let running = c40_start(&catalog, "boot-1", crate::ListenerSocketOptions::default())
        .await
        .expect("start");
    let fence = running.handle.node_fence();
    assert!(!fence.takes_fence());
    assert!(c40_no_fence(&catalog).await, "it took a fence");
    assert!(running.readiness().is_ready());

    catalog
        .establish_node_fence(&c40_boot("boot-2"), crate::node_fence::NODE_FENCE_TTL)
        .await
        .expect("a served relay of the node takes the fence");
    assert!(fence.observe_refusal(
        &CatalogError::Conflict(tunnel_catalog::NODE_FENCED),
        crate::node_fence::NodeFenceEvidence::Claim,
    ));
    assert!(
        !running.readiness().is_ready(),
        "a relay that refuses every device as fenced reported ready"
    );
    fence.check_once(&shared).await;
    assert!(!running.readiness().is_ready(), "the holder is still there");

    assert!(
        catalog
            .clear_node_fence(&c40_boot("boot-2"))
            .await
            .expect("the holder stops")
    );
    fence.check_once(&shared).await;
    assert!(running.readiness().is_ready());
    assert!(c40_no_fence(&catalog).await, "it wrote a fence");
    running.shutdown().await.expect("orderly shutdown");
    assert!(c40_no_fence(&catalog).await);
}

/// A relay with the node fence and one live device session on a catalog
/// whose owner releases can be delayed.
async fn c40_serving_relay() -> (
    HeldCatalog,
    Uuid,
    Uuid,
    RunningRelay,
    super::ControlRegistration,
) {
    let (catalog, tenant_id, device_id, identity) = prepared_lifecycle_catalog().await;
    let running = c40_start_on(
        Arc::new(catalog.clone()),
        "boot-1",
        crate::ListenerSocketOptions {
            node_boot_fence: true,
            ..crate::ListenerSocketOptions::default()
        },
    )
    .await
    .expect("start");
    let registration = running
        .handle
        .register_forwarded_control(
            identity,
            LIFECYCLE_SPKI.to_owned(),
            lifecycle_hello(device_id),
        )
        .await
        .expect("register a live session");
    assert_eq!(still_claimed(&catalog, tenant_id, &[device_id]).await, 1);
    assert!(c40_fence_names(&catalog.inner, "boot-1").await);
    (catalog, tenant_id, device_id, running, registration)
}

/// Task row M6-C40 (second review): a stopping relay keeps its node's fence
/// until its sessions are closed and its owner releases have run.  Given
/// back earlier, a sibling it fenced could take the fence and serve beside
/// a process that still holds sessions and live owner records.  The owner
/// release is held in flight here; the fence must still be this boot's, and
/// is gone once the stop has finished.
#[tokio::test]
async fn m6c40_a_stopping_relay_keeps_the_node_fence_until_its_owner_releases_have_run() {
    let (catalog, tenant_id, device_id, running, registration) = c40_serving_relay().await;
    catalog.release_delay_ms.store(500, Ordering::Release);
    let stop = tokio::spawn(running.shutdown());
    timeout(Duration::from_secs(5), async {
        while catalog.releases_in_flight.load(Ordering::Acquire) == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the stop reaches the owner release");
    assert_eq!(still_claimed(&catalog, tenant_id, &[device_id]).await, 1);
    assert!(
        c40_fence_names(&catalog.inner, "boot-1").await,
        "the node fence was given back while an owner record was still unreleased"
    );
    stop.await.expect("join").expect("orderly shutdown");
    assert_eq!(still_claimed(&catalog, tenant_id, &[device_id]).await, 0);
    assert!(
        c40_no_fence(&catalog.inner).await,
        "a relay that stopped in order left its node fence behind"
    );
    drop(registration);
}

/// Task row M6-C40 (second review): a stop that did not record a complete
/// owner release does not give the fence back.  More live sessions than the
/// cleanup queue holds, with releases that outlast the shutdown deadline,
/// leave owner records abandoned to their leases (the case
/// `close_all_logs_the_abandoned_live_session_owner_count` builds); the
/// fence then stays and lapses with its lifetime.
#[tokio::test(start_paused = true)]
async fn m6c40_a_stop_with_an_incomplete_owner_release_keeps_the_node_fence() {
    const LIVE: usize = super::CLEANUP_QUEUE_CAPACITY * 2 + 5;
    let catalog = HeldCatalog::new();
    let running = c40_start_on(
        Arc::new(catalog.clone()),
        "boot-1",
        crate::ListenerSocketOptions {
            node_boot_fence: true,
            ..crate::ListenerSocketOptions::default()
        },
    )
    .await
    .expect("start");
    let handle = running.handle.clone();
    let (tenant_id, device_ids, registrations) =
        register_live_sessions(&handle, &catalog, LIVE).await;
    catalog.release_delay_ms.store(10_000, Ordering::Release);
    let stopped = timeout(Duration::from_secs(60), running.shutdown())
        .await
        .expect("shutdown is bounded");
    drop(stopped);
    catalog.release_delay_ms.store(0, Ordering::Release);
    assert!(
        !handle.owner_release_complete(),
        "the owner release was complete; this test needs it incomplete"
    );
    assert!(still_claimed(&catalog, tenant_id, &device_ids).await > 0);
    assert!(
        c40_fence_names(&catalog.inner, "boot-1").await,
        "the node fence was given back after an incomplete owner release"
    );
    drop(registrations);
}

/// Task row M6-C40 (second review): a start whose fence write landed but
/// was reported as failed does not start, and deletes the fence it may have
/// written, so a serving relay of the node is not left fenced by a process
/// that never ran.
#[tokio::test]
async fn m6c40_a_start_whose_fence_write_landed_but_failed_leaves_no_fence() {
    let catalog = HeldCatalog::new();
    catalog
        .establish_lands_then_errors
        .store(true, Ordering::Release);
    let failed = c40_start_on(
        Arc::new(catalog.clone()),
        "boot-1",
        crate::ListenerSocketOptions {
            node_boot_fence: true,
            ..crate::ListenerSocketOptions::default()
        },
    )
    .await;
    assert!(
        matches!(failed, Err(RelayError::NodeFence(_))),
        "the start did not fail on the fence"
    );
    assert!(
        c40_no_fence(&catalog.inner).await,
        "a start that failed on its fence write left the fence behind"
    );
}

#[path = "actor_shutdown_order_tests.rs"]
mod shutdown_order_tests;
