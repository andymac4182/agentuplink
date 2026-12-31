//! Explicit opt-in peer registration. Redis writers are trusted to admit
//! members. The private key stays in memory and mTLS proves possession.
use std::{net::SocketAddr, sync::Arc, time::Duration};

use tokio::{
    task::JoinHandle,
    time::{Instant, sleep_until, timeout_at},
};
use tokio_util::sync::{CancellationToken, DropGuard};
use tunnel_catalog::{CatalogError, PeerLease, RedisCatalog, SharedCatalog};
use tunnel_cluster_runtime::{
    CheckpointAuthorityError, MembershipRuntime, MembershipRuntimeConfig, redis_membership_runtime,
};
use tunnel_transport::{
    ApprovedPeerCertificate, PeerTrust, RotatingPeerIdentity, spki_sha256_from_der,
};

use super::StartupError;

pub(super) struct Registry {
    pub identity: Arc<RotatingPeerIdentity>,
    pub trust: Arc<PeerTrust>,
    pub membership: Arc<MembershipRuntime>,
    catalog: Arc<RedisCatalog>,
    lease: PeerLease,
}

impl Registry {
    pub fn prepare(
        catalog: &SharedCatalog,
        endpoint: SocketAddr,
        config: MembershipRuntimeConfig,
    ) -> Result<Self, StartupError> {
        let catalog = Arc::clone(catalog)
            .redis_peer_registry()
            .ok_or("Redis-authoritative membership requires a Redis catalog")?;
        let server_name = endpoint.ip().to_string();
        let identity = RotatingPeerIdentity::from_self_signed_peer(
            config.node_id.clone(),
            [server_name.clone()],
            Duration::from_secs(365 * 24 * 60 * 60),
        )?;
        let lease = PeerLease {
            node_id: config.node_id.clone(),
            boot_id: config.boot_id.clone(),
            endpoint,
            server_name,
            certificate_der: identity.current_certificate_der(),
        };
        let trust = PeerTrust::new(tunnel_cluster::membership::MAX_AUTHORIZED_NODES)?;
        let pins = Arc::clone(&trust);
        let membership = redis_membership_runtime(
            Arc::clone(&catalog),
            lease.clone(),
            config.with_local_spki_sha256(identity.current_spki().to_hex())?,
            move |roster| {
                let invalid = || CheckpointAuthorityError::InvalidResponse;
                let approved = roster
                    .iter()
                    .map(|live| {
                        let peer = &live.lease;
                        let spki =
                            spki_sha256_from_der(&peer.certificate_der).map_err(|_| invalid())?;
                        ApprovedPeerCertificate::new(
                            peer.node_id.clone(),
                            peer.certificate_der.clone(),
                            spki,
                            live.expires_at_millis,
                        )
                        .map_err(|_| invalid())
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                pins.replace_approved(approved).map_err(|_| invalid())
            },
        )?;
        Ok(Self {
            identity,
            trust,
            membership,
            catalog,
            lease,
        })
    }

    /// Called after binding the private listener and before consuming the
    /// first snapshot. No renewal may reclaim a missing or superseded lease.
    pub async fn register(
        self,
        cluster: &crate::ClusterConfig,
        shutdown: CancellationToken,
    ) -> Result<Registration, StartupError> {
        let ttl = Duration::from_secs(cluster.membership_record_lifetime_seconds);
        let refresh = Duration::from_secs(cluster.membership_refresh_seconds);
        let Self { catalog, lease, .. } = self;
        let started = Instant::now();
        catalog.claim_peer_lease(&lease, ttl).await?;
        let stop = CancellationToken::new();
        let guard = stop.clone().drop_guard();
        let task = tokio::spawn(async move {
            tokio::select! {
                biased;
                () = stop.cancelled() => {}
                () = keep_registered(&catalog, &lease, started, ttl, refresh) => {
                    tracing::warn!("lost peer registration, stopping relay");
                    shutdown.cancel();
                }
            }
            // A cancelled startup, a dropped relay and an ordered shutdown
            // all use the same compare-and-remove operation. A crash leaves
            // at most one short-lived lease.
            catalog.release_peer_lease(&lease).await.map(|_| ())
        });
        Ok(Registration { guard, task })
    }
}

/// A transport error can mean a renewal committed but its reply was lost.
/// Confirm the exact boot before another renewal. Neither a read nor a late
/// reply extends the local monotonic deadline past the proven lease.
async fn keep_registered(
    catalog: &RedisCatalog,
    lease: &PeerLease,
    started: Instant,
    ttl: Duration,
    refresh: Duration,
) {
    let mut deadline = started + ttl;
    let mut next = started + refresh;
    let mut confirm = false;
    loop {
        sleep_until(next.min(deadline)).await;
        let now = Instant::now();
        if now >= deadline {
            return;
        }
        let limit = deadline.min(now + refresh);
        if confirm {
            match timeout_at(limit, catalog.live_peer_leases()).await {
                Ok(Ok(roster)) if roster.iter().any(|peer| peer.lease == *lease) => {
                    confirm = false;
                    continue;
                }
                Err(_) => {}
                Ok(Err(e)) if e.is_no_answer() => {}
                _ => return,
            }
        } else {
            match timeout_at(limit, catalog.renew_peer_lease(lease, ttl)).await {
                Ok(Ok(_)) => {
                    deadline = now + ttl;
                    next = now + refresh;
                    continue;
                }
                Err(_) | Ok(Err(CatalogError::WriteOutcomeUnknown(_))) => {}
                Ok(Err(e)) if e.is_no_answer() => {}
                _ => return,
            }
            tracing::warn!("checking peer registration after an inconclusive renewal");
            confirm = true;
        }
        next = Instant::now() + Duration::from_secs(1);
    }
}

pub(super) struct Registration {
    guard: DropGuard,
    task: JoinHandle<Result<(), tunnel_catalog::CatalogError>>,
}

impl Registration {
    pub async fn stop(self) -> Result<(), StartupError> {
        drop(self.guard);
        // Listeners and the owning actor have already stopped. An unreachable
        // registry will age out this exact boot, just as it would after a crash.
        // Still report malformed responses and task failures to the host.
        match tokio::time::timeout(Duration::from_secs(3), self.task).await {
            Ok(Ok(Ok(()))) => return Ok(()),
            Ok(Ok(Err(error)))
                if !error.is_no_answer()
                    && !matches!(error, CatalogError::WriteOutcomeUnknown(_)) =>
            {
                return Err(error.into());
            }
            Ok(Err(error)) => return Err(error.into()),
            _ => tracing::warn!("peer release unconfirmed, waiting for registration TTL"),
        }
        Ok(())
    }
}
