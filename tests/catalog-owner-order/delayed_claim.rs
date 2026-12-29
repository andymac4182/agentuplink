//! AU-CATALOG-ORDER-01. Dispatch, report a lost reply, let the cleanup
//! worker finish a read, then deliver the original write once. This models
//! the order at the Catalog boundary without assuming a Redis delivery time.

use super::*;
use crate::actor::{
    ControlRegistration, OWNER_RELEASE_RETRY_INTERVAL, RUNNING_RELAY_SHUTDOWN_TIMEOUT,
    departure_may_be_published, release_claim_bounded,
};
use tokio::sync::Notify;

pub(super) struct Gate {
    dispatched: mpsc::Sender<OwnerClaimRequest>,
    timeout: Notify,
    pub(super) absent: Notify,
    pub(super) released: Notify,
}

impl Gate {
    pub(super) async fn hold(&self, request: &OwnerClaimRequest) -> CatalogError {
        self.dispatched
            .try_send(request.clone())
            .expect("one claim");
        self.timeout.notified().await;
        CatalogError::WriteOutcomeUnknown(UnknownWriteCause::ReplyTimeout)
    }
}

struct Scenario {
    catalog: Arc<LostReplyCatalog>,
    relay: crate::RelayHandle,
    spki: String,
    other_spki: String,
    grant: GrantSpec,
}

impl Scenario {
    async fn new(gate: Option<Gate>) -> Self {
        let (fixture, .., spki, other_spki) = shared_device_fixture();
        let mut catalog = LostReplyCatalog::new();
        catalog.delayed_claim = gate;
        catalog.seed_fixture(&fixture).await.unwrap();
        let catalog = Arc::new(catalog);
        let relay = relay_over(&catalog);
        Self {
            catalog,
            relay,
            spki,
            other_spki,
            grant: fixture.grants[0].clone(),
        }
    }

    async fn register(&self, spki: &str) -> Result<ControlRegistration, crate::RelayError> {
        let device = self
            .catalog
            .resolve_device(spki, Utc::now())
            .await
            .unwrap()
            .unwrap();
        let hello = hello("ordering", device.device_id);
        self.relay
            .register_forwarded_control(device, spki.to_owned(), hello)
            .await
    }

    async fn assert_offline(&self) {
        let spec = &self.grant;
        let consumer = AuthenticatedConsumer {
            tenant_id: spec.tenant_id,
            principal_id: spec.principal_id,
        };
        let now = Utc::now();
        let grant = self
            .catalog
            .authorize(&consumer, spec.device_id, spec.service_id, now, now)
            .await
            .unwrap()
            .expect("the consumer is authorized");
        let outcome = self
            .relay
            .dispatch_echo(
                consumer,
                spec.device_id,
                spec.service_id,
                grant,
                b"probe".to_vec(),
                now + ChronoDuration::minutes(1),
            )
            .await
            .unwrap();
        assert!(matches!(
            outcome,
            EchoOutcome::Failure {
                code: "DEVICE_OFFLINE",
                execution: "not_dispatched",
            }
        ));
        let snapshot = self.relay.snapshot().await.unwrap();
        assert!(snapshot.sessions.is_empty());
        assert_eq!(snapshot.lifetime_application_dispatches, 0);
    }
}

/// Only the test receives the held request. Deliver directly to the inner
/// authority so that a second submission by the relay is always visible.
async fn after_miss() -> (Scenario, OwnerClaimRequest) {
    let (dispatched, mut held) = mpsc::channel(1);
    let case = Scenario::new(Some(Gate {
        dispatched,
        timeout: Notify::new(),
        absent: Notify::new(),
        released: Notify::new(),
    }))
    .await;
    let catalog = &case.catalog;
    let gate = catalog.delayed_claim.as_ref().unwrap();
    let request = tokio::time::timeout(Duration::from_secs(2), async {
        let (answer, request) = tokio::join!(case.register(&case.spki), async {
            let request = held.recv().await.unwrap();
            case.assert_offline().await;
            assert_eq!(catalog.current_owner_calls.load(Ordering::Acquire), 0);
            gate.timeout.notify_one();
            request
        });
        let timeout = CatalogError::WriteOutcomeUnknown(UnknownWriteCause::ReplyTimeout);
        assert!(matches!(
            answer,
            Err(crate::RelayError::Catalog(reason)) if reason == timeout.to_string()
        ));
        gate.absent.notified().await;
        case.assert_offline().await;
        request
    })
    .await
    .expect("dispatch, timeout and cleanup's completed empty read");
    assert_eq!(catalog.claim_calls.load(Ordering::Acquire), 1);
    assert_eq!(catalog.current_owner_calls.load(Ordering::Acquire), 1);
    assert_eq!(catalog.release_calls.load(Ordering::Acquire), 0);
    (case, request)
}

#[tokio::test(start_paused = true)]
async fn clean_join_skips_owner_readback() {
    let case = Scenario::new(None).await;
    let (catalog, relay) = (&case.catalog, &case.relay);
    let _control = case.register(&case.spki).await.unwrap();
    assert_eq!(catalog.claim_calls.load(Ordering::Acquire), 1);
    assert_eq!(catalog.current_owner_calls.load(Ordering::Acquire), 0);
    assert_eq!(catalog.release_calls.load(Ordering::Acquire), 0);
    relay.shutdown().await.unwrap();
    assert!(relay.owner_release_complete());
    assert_eq!(catalog.release_calls.load(Ordering::Acquire), 1);
}

#[tokio::test(start_paused = true)]
async fn late_publication_can_block_a_new_session_until_the_original_expiry() {
    let (case, request) = after_miss().await;
    let (catalog, relay) = (&case.catalog, &case.relay);
    let late = catalog.inner.claim_owner(&request).await.unwrap();
    assert_eq!(late.lease_expires_at, request.lease_expires_at);
    // Only this explicit new connection may cause a second claim.
    assert_eq!(catalog.claim_calls.load(Ordering::Acquire), 1);
    assert!(matches!(
        case.register(&case.spki).await,
        Err(crate::RelayError::OwnerBusy)
    ));
    assert_eq!(catalog.claim_calls.load(Ordering::Acquire), 2);
    case.assert_offline().await;
    // Paused Tokio time does not change UTC. Query the memory authority at
    // the two explicit instants without advancing the worker's retry clock.
    let (tenant, device, expiry) = (
        request.tenant_id,
        request.device_id,
        request.lease_expires_at,
    );
    let authority = &catalog.inner;
    assert_eq!(
        authority
            .current_owner(tenant, device, expiry - ChronoDuration::microseconds(1))
            .await
            .unwrap(),
        Some(late)
    );
    assert_eq!(
        authority
            .current_owner(tenant, device, expiry)
            .await
            .unwrap(),
        None
    );
    assert_eq!(catalog.claim_calls.load(Ordering::Acquire), 2);
    assert_eq!(catalog.renew_calls.load(Ordering::Acquire), 0);
    assert_eq!(catalog.release_calls.load(Ordering::Acquire), 0);
    let _ = relay.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn a_successor_before_publication_survives_the_late_claim_and_cleanup() {
    let (case, request) = after_miss().await;
    let (catalog, relay) = (&case.catalog, &case.relay);
    let successor = OwnerClaimRequest {
        session_id: "successor".into(),
        ..request.clone()
    };
    let owner = catalog.inner.claim_owner(&successor).await.unwrap();
    assert!(matches!(
        catalog.inner.claim_owner(&request).await,
        Err(CatalogError::OwnerBusy)
    ));
    // Exercise the real identity check even if the first miss retired the guard.
    let shared = Arc::clone(catalog) as SharedCatalog;
    let _ = release_claim_bounded(&shared, &request).await;
    assert_eq!(catalog.current_owner_calls.load(Ordering::Acquire), 2);
    let _ = relay.shutdown().await;
    assert_eq!(catalog.claim_calls.load(Ordering::Acquire), 1);
    assert_eq!(catalog.release_calls.load(Ordering::Acquire), 0);
    assert_eq!(
        catalog
            .inner
            .current_owner(request.tenant_id, request.device_id, Utc::now())
            .await
            .unwrap(),
        Some(owner)
    );
}

#[tokio::test(start_paused = true)]
async fn a_missing_claim_does_not_delay_another_tenants_release() {
    let (case, request) = after_miss().await;
    let (catalog, relay) = (&case.catalog, &case.relay);
    let control = case.register(&case.other_spki).await.unwrap();
    assert_ne!(control.key.tenant_id, request.tenant_id);
    assert_eq!(control.key.device_id, request.device_id);
    assert!(relay.disconnect_control(control.key).await);
    let gate = catalog.delayed_claim.as_ref().unwrap();
    tokio::time::timeout(OWNER_RELEASE_RETRY_INTERVAL / 2, gate.released.notified())
        .await
        .expect("a successful lookup must not hold up unrelated releases");
    assert_eq!(catalog.claim_calls.load(Ordering::Acquire), 2);
    assert_eq!(catalog.release_calls.load(Ordering::Acquire), 1);
    let _ = relay.shutdown().await;
}

/// Staged acceptance check. The release must happen before shutdown.
#[tokio::test(start_paused = true)]
#[ignore = "AU-CATALOG-ORDER-01 pending owner cleanup review"]
async fn a_late_claim_is_released_while_the_relay_stays_up() {
    let (case, request) = after_miss().await;
    let (catalog, relay) = (&case.catalog, &case.relay);
    catalog.inner.claim_owner(&request).await.unwrap();
    let gate = catalog.delayed_claim.as_ref().unwrap();
    let released =
        tokio::time::timeout(OWNER_RELEASE_RETRY_INTERVAL * 2, gate.released.notified()).await;
    let remaining = current_session(catalog, &request).await;
    case.assert_offline().await;
    let stopped = relay.shutdown().await;
    released.expect("cleanup must revisit the missed publication before shutdown");
    assert_eq!(remaining, None);
    assert_eq!(catalog.claim_calls.load(Ordering::Acquire), 1);
    assert_eq!(catalog.renew_calls.load(Ordering::Acquire), 0);
    assert_eq!(catalog.release_calls.load(Ordering::Acquire), 1);
    stopped.unwrap();
    assert!(relay.owner_release_complete());
}

#[tokio::test(start_paused = true)]
#[ignore = "AU-CATALOG-ORDER-01 pending owner cleanup review"]
async fn a_miss_before_publication_is_not_clean_departure_evidence() {
    let (case, request) = after_miss().await;
    let (catalog, relay) = (&case.catalog, &case.relay);
    let stop = tokio::time::timeout(RUNNING_RELAY_SHUTDOWN_TIMEOUT, relay.shutdown()).await;
    assert!(stop.is_ok(), "shutdown exceeded its existing budget");
    assert!(!relay.actor_completion.failed());
    assert!(!relay.maintenance_completion.failed());
    catalog.inner.claim_owner(&request).await.unwrap();
    assert_eq!(catalog.claim_calls.load(Ordering::Acquire), 1);
    assert!(!departure_may_be_published(
        &stop,
        relay.owner_release_complete()
    ));
    assert!(!relay.owner_release_complete(), "a claim can still publish");
}
