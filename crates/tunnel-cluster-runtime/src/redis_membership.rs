//! Optional membership for a private cluster whose lease writers are trusted.
//!
//! Each reconciliation reads a complete roster once. An ephemeral, process-only
//! issuer translates it into the signed checkpoint and records consumed by the
//! usual verifier. The issuer confers no independent authority: anyone who can
//! write this Redis directory can grant peer access. Nothing signed here is
//! written back to Redis, served over the network or shared between processes.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use chrono::{DateTime, TimeDelta, Utc};
use rustls::{
    client::verify_server_name,
    pki_types::{CertificateDer, ServerName},
    server::ParsedCertificate,
};
use tokio::sync::watch;
use tunnel_catalog::{
    LivePeerLease, PeerLease, RedisCatalog, SignedMembershipRecord as CatalogRecord,
};
use tunnel_cluster::membership::{
    MEMBERSHIP_SCHEMA_VERSION, MembershipCheckpoint, MembershipError, MembershipIssuer,
    MembershipRecord, MembershipVerifier, MembershipVersionState, RELAY_PEER_ROLE, RelayKey,
    TrustedPublisherKey,
};
use tunnel_transport::{TlsIdentity, leaf_identity_from_der};
use zeroize::Zeroize;

use crate::membership_runtime::{
    CheckpointAuthority, CheckpointAuthorityError as AuthorityError, CheckpointRequest,
    CheckpointResponse, MAX_MEMBERSHIP_RECORDS, MembershipFuture, MembershipRecordSource,
    MembershipRuntime, MembershipRuntimeConfig, MembershipRuntimeError, MembershipSourceError,
};

/// Create a membership runtime explicitly trusting this Redis lease directory.
///
/// Isolate its write credentials and use authenticated Redis. A writer controls
/// membership. The version fence covers this process only. Restore a rolled-back
/// directory under a fresh deployment incarnation. The ordinary signed directory
/// and external checkpoint constructors do not opt in to this authority model.
///
/// The host claims and renews `local` separately. Its peer certificate must
/// match the configured node, boot and observed SPKI. Call `bootstrap` or
/// `start` after claiming. A successful reconciliation synchronously calls
/// `set_pins` with the complete verified roster (including this node), with
/// deadlines limited to the signed membership and certificate lifetimes.
/// Atomically replace the TLS pins, enforce those deadlines independently,
/// and keep the ordinary mutual TLS handshake and runtime admission checks.
/// An empty slice means withdraw all pins. The callback must not block.
///
/// # Errors
/// Returns an error for inconsistent local identity, catalog incarnation,
/// verifier policy or unavailable process-local signing material.
pub fn redis_membership_runtime(
    catalog: Arc<RedisCatalog>,
    local: PeerLease,
    config: MembershipRuntimeConfig,
    set_pins: impl Fn(&[LivePeerLease]) -> Result<(), AuthorityError> + Send + Sync + 'static,
) -> Result<Arc<MembershipRuntime>, MembershipRuntimeError> {
    if catalog.deployment_incarnation() != Some(config.deployment_incarnation.as_str()) {
        return Err(MembershipRuntimeError::InvalidConfiguration);
    }
    runtime(
        Box::new(move || {
            let catalog = catalog.clone();
            Box::pin(async move {
                catalog
                    .live_peer_leases()
                    .await
                    .map_err(|_| AuthorityError::Transport)
            })
        }),
        local,
        config,
        Box::new(set_pins),
    )
}

type ReadLeases = Box<
    dyn Fn() -> MembershipFuture<'static, Result<Vec<LivePeerLease>, AuthorityError>> + Send + Sync,
>;
type InstallPins = Box<dyn Fn(&[LivePeerLease]) -> Result<(), AuthorityError> + Send + Sync>;

fn runtime(
    read: ReadLeases,
    local: PeerLease,
    config: MembershipRuntimeConfig,
    set_pins: InstallPins,
) -> Result<Arc<MembershipRuntime>, MembershipRuntimeError> {
    config.validate()?;
    let identity = peer_identity(&local, Utc::now())
        .map_err(|_| MembershipRuntimeError::InvalidConfiguration)?;
    if local.node_id != config.node_id
        || local.boot_id != config.boot_id
        || config.local_spki_sha256.as_deref() != Some(identity.spki_sha256().to_hex().as_str())
    {
        return Err(MembershipRuntimeError::InvalidConfiguration);
    }
    let (issuer, mut encoded) = MembershipIssuer::generate("local-lease-directory")
        .map_err(MembershipRuntimeError::Membership)?;
    encoded.zeroize();
    let publisher = TrustedPublisherKey::new(
        issuer.key_id(),
        issuer
            .public_key()
            .map_err(MembershipRuntimeError::Membership)?,
    )
    .map_err(MembershipRuntimeError::Membership)?;
    let leases = Arc::new(LeaseDirectory {
        local,
        config: config.clone(),
        issuer,
        read,
        set_pins,
        batch: watch::Sender::new(Arc::default()),
        pristine: MembershipVerifier::new(config.verifier_policy()?, [publisher.clone()])
            .map_err(MembershipRuntimeError::Membership)?,
    });
    MembershipRuntime::with_source_and_optional_store(
        leases.clone(),
        leases.clone(),
        config,
        [publisher],
        None,
        Some(leases),
    )
}

fn peer_identity(lease: &PeerLease, now: DateTime<Utc>) -> Result<TlsIdentity, AuthorityError> {
    let der = CertificateDer::from(lease.certificate_der.as_slice());
    let cert = ParsedCertificate::try_from(&der).map_err(|_| AuthorityError::InvalidResponse)?;
    let name = ServerName::try_from(lease.server_name.as_str())
        .map_err(|_| AuthorityError::InvalidResponse)?;
    verify_server_name(&cert, &name).map_err(|_| AuthorityError::InvalidResponse)?;
    let identity = leaf_identity_from_der(&der).map_err(|_| AuthorityError::InvalidResponse)?;
    if !identity.role().is_peer()
        || identity.role_id() != lease.node_id
        || now.timestamp() < identity.certificate_not_before()
        || now.timestamp() >= identity.certificate_expires_at()
    {
        return Err(AuthorityError::InvalidResponse);
    }
    Ok(identity)
}

pub(crate) struct LeaseDirectory {
    read: ReadLeases,
    set_pins: InstallPins,
    local: PeerLease,
    config: MembershipRuntimeConfig,
    issuer: MembershipIssuer,
    pristine: MembershipVerifier,
    // The runtime owner serializes complete reconciliation passes. The record
    // source reads precisely the batch that produced the checkpoint.
    batch: watch::Sender<Arc<Batch>>,
}

#[derive(Default)]
struct Batch {
    checkpoint: u64,
    highest: u64,
    entries: BTreeMap<String, Entry>,
}

#[derive(Clone)]
struct Entry {
    lease: LivePeerLease,
    signed: CatalogRecord,
    expires: DateTime<Utc>,
}

impl LeaseDirectory {
    /// The normal verifier retains a fence for every historical node. The
    /// directory has a single, strictly increasing Redis counter across nodes,
    /// so the last complete roster and that one fence suffice even after more
    /// than MAX_MEMBERSHIP_RECORDS *distinct* hosts have come and gone.
    pub(crate) fn candidate(
        &self,
        current: &MembershipVerifier,
    ) -> Result<MembershipVerifier, MembershipError> {
        let previous = current.version_state();
        let batch = self.batch.borrow().clone();
        if previous
            .node_versions
            .keys()
            .all(|node| batch.entries.contains_key(node))
        {
            // Keep all verified bytes for ordinary renewals and additions.
            return Ok(current.clone());
        }
        let mut candidate = self.pristine.clone();
        candidate.restore_version_state(MembershipVersionState {
            checkpoint_version: previous.checkpoint_version,
            node_versions: BTreeMap::new(),
        })?;
        Ok(candidate)
    }

    fn sign_entry(
        &self,
        lease: LivePeerLease,
        identity: &TlsIdentity,
        now: DateTime<Utc>,
        expires: DateTime<Utc>,
    ) -> Result<Entry, AuthorityError> {
        let record = MembershipRecord {
            schema_version: MEMBERSHIP_SCHEMA_VERSION,
            deployment_id: self.config.deployment_id.clone(),
            deployment_incarnation: self.config.deployment_incarnation.clone(),
            node_id: lease.lease.node_id.clone(),
            record_version: lease.version,
            roles: vec![RELAY_PEER_ROLE.to_owned()],
            peer_endpoint: lease.lease.endpoint.to_string(),
            server_name: lease.lease.server_name.clone(),
            keys: vec![RelayKey {
                key_id: lease.lease.boot_id.clone(),
                spki_sha256: identity.spki_sha256().to_hex(),
                not_before: now,
                expires_at: expires,
                revoked: false,
            }],
            issued_at: now,
            not_before: now,
            expires_at: expires,
        };
        let signed = CatalogRecord {
            version: lease.version,
            bytes: self
                .issuer
                .sign_membership_bytes(record)
                .map_err(|_| AuthorityError::InvalidResponse)?,
        };
        Ok(Entry {
            lease,
            signed,
            expires,
        })
    }

    fn prepare(
        &self,
        request: CheckpointRequest,
        leases: Vec<LivePeerLease>,
        now: DateTime<Utc>,
    ) -> Result<CheckpointResponse, AuthorityError> {
        if leases.len() > MAX_MEMBERSHIP_RECORDS {
            return Err(AuthorityError::BodyTooLarge);
        }
        let prior = self.batch.borrow().clone();
        let mut batch = Batch {
            checkpoint: prior
                .checkpoint
                .checked_add(1)
                .ok_or(AuthorityError::InvalidResponse)?,
            highest: prior.highest,
            entries: BTreeMap::new(),
        };
        let mut versions = BTreeSet::new();
        let mut nodes = BTreeSet::new();
        let mut keys = BTreeSet::new();
        let lifetime = TimeDelta::from_std(self.config.membership_record_lifetime)
            .map_err(|_| AuthorityError::InvalidRequest)?;
        let skew = TimeDelta::from_std(self.config.max_clock_skew)
            .map_err(|_| AuthorityError::InvalidRequest)?;
        for lease in leases {
            let node = lease.lease.node_id.clone();
            if lease.version == 0 || !versions.insert(lease.version) || !nodes.insert(node.clone())
            {
                return Err(AuthorityError::InvalidResponse);
            }
            batch.highest = batch.highest.max(lease.version);
            // A different owner of this node ID is a local withdrawal on
            // every pass, even if it presents the same certificate.
            if node == self.local.node_id && lease.lease != self.local {
                continue;
            }
            let until = DateTime::from_timestamp_millis(lease.expires_at_millis)
                .and_then(|at| at.checked_sub_signed(skew))
                .ok_or(AuthorityError::InvalidResponse)?;
            // Redis can expire a peer between the read and verification. An
            // absent peer withdraws its route, without taking other peers down.
            if until <= now {
                continue;
            }
            let identity = peer_identity(&lease.lease, now)?;
            if !keys.insert(identity.spki_sha256()) {
                return Err(AuthorityError::InvalidResponse);
            }
            // A repeated Redis version must represent exactly the same bytes.
            // Never slide its issuance or expiry on a fresh checkpoint. A
            // removed node cannot reappear without a new Redis write.
            let entry = if lease.version <= prior.highest {
                prior
                    .entries
                    .get(&node)
                    .filter(|previous| previous.lease == lease)
                    .ok_or(AuthorityError::InvalidResponse)?
                    .clone()
            } else {
                let certificate_expiry =
                    DateTime::from_timestamp(identity.certificate_expires_at(), 0)
                        .ok_or(AuthorityError::InvalidResponse)?;
                let expires = until.min(certificate_expiry).min(now + lifetime);
                self.sign_entry(lease, &identity, now, expires)?
            };
            if entry.expires > now {
                batch.entries.insert(node, entry);
            }
        }
        let bytes = self
            .issuer
            .sign_checkpoint_bytes(MembershipCheckpoint {
                schema_version: MEMBERSHIP_SCHEMA_VERSION,
                deployment_id: request.deployment_id,
                deployment_incarnation: request.deployment_incarnation,
                checkpoint_version: batch.checkpoint,
                nonce: request.nonce,
                minimum_versions: batch
                    .entries
                    .iter()
                    .map(|(node, entry)| (node.clone(), entry.signed.version))
                    .collect(),
                issued_at: now,
                not_before: now,
                expires_at: now + lifetime,
            })
            .map_err(|_| AuthorityError::InvalidResponse)?;
        let response = CheckpointResponse::new(bytes)?;
        self.batch.send_replace(Arc::new(batch));
        Ok(response)
    }

    /// Called by the owner after all records and local readiness checks have
    /// passed, before the corresponding route set becomes visible.
    pub(crate) fn install_pins(&self, verified: &MembershipVerifier) -> Result<(), AuthorityError> {
        let batch = self.batch.borrow().clone();
        let now = Utc::now();
        let mut pins = Vec::with_capacity(batch.entries.len());
        for (node, entry) in &batch.entries {
            let membership = verified
                .retained_membership(node)
                .filter(|membership| membership.signed_bytes() == entry.signed.bytes)
                .ok_or(AuthorityError::InvalidResponse)?;
            let pin = membership
                .active_key(now)
                .ok_or(AuthorityError::InvalidResponse)?;
            if pin.key_id != entry.lease.lease.boot_id || entry.expires <= now {
                return Err(AuthorityError::InvalidResponse);
            }
            let mut bounded = entry.lease.clone();
            bounded.expires_at_millis = entry.expires.timestamp_millis();
            pins.push(bounded);
        }
        (self.set_pins)(&pins)
    }

    pub(crate) fn withdraw(&self) {
        if (self.set_pins)(&[]).is_err() {
            tracing::warn!("could not withdraw lease directory TLS pins");
        }
    }
}

impl CheckpointAuthority for LeaseDirectory {
    fn fetch_checkpoint<'a>(
        &'a self,
        request: CheckpointRequest,
    ) -> MembershipFuture<'a, Result<CheckpointResponse, AuthorityError>> {
        Box::pin(async move {
            if request.deployment_id != self.config.deployment_id
                || request.deployment_incarnation != self.config.deployment_incarnation
            {
                return Err(AuthorityError::InvalidRequest);
            }
            let leases = (self.read)().await?;
            self.prepare(request, leases, Utc::now())
        })
    }
}

impl MembershipRecordSource for LeaseDirectory {
    fn read_signed_memberships<'a>(
        &'a self,
    ) -> MembershipFuture<'a, Result<Vec<CatalogRecord>, MembershipSourceError>> {
        Box::pin(async move {
            let batch = self.batch.borrow().clone();
            Ok(batch
                .entries
                .values()
                .map(|entry| entry.signed.clone())
                .collect())
        })
    }
}

#[cfg(test)]
mod tests {
    use std::{
        sync::atomic::{AtomicBool, Ordering},
        time::Duration,
    };

    use rcgen::{CertificateParams, KeyPair, SanType};
    use tunnel_cluster::membership::PrivateEndpointPolicy;

    use super::*;
    use crate::{MembershipPeerIdentity, MembershipReadiness};

    fn lease(node: &str, version: u64) -> LivePeerLease {
        let name = "10.1.1.42";
        let mut params = CertificateParams::new(vec![name.to_owned()]).unwrap();
        params.subject_alt_names.push(SanType::URI(
            format!("urn:agent-tunnel:peer:{node}").try_into().unwrap(),
        ));
        let cert = params.self_signed(&KeyPair::generate().unwrap()).unwrap();
        LivePeerLease {
            lease: PeerLease {
                node_id: node.to_owned(),
                boot_id: format!("boot-{node}"),
                endpoint: format!("{name}:8443").parse().unwrap(),
                server_name: name.to_owned(),
                certificate_der: cert.der().to_vec(),
            },
            version,
            expires_at_millis: Utc::now().timestamp_millis() + 45_000,
        }
    }

    fn identity(peer: &LivePeerLease) -> MembershipPeerIdentity {
        MembershipPeerIdentity::new(
            &peer.lease.node_id,
            &peer.lease.boot_id,
            leaf_identity_from_der(&peer.lease.certificate_der)
                .unwrap()
                .spki_sha256()
                .to_hex(),
        )
    }

    struct Fixture {
        local: LivePeerLease,
        roster: watch::Sender<Vec<LivePeerLease>>,
        pins: watch::Receiver<Vec<LivePeerLease>>,
        runtime: Arc<MembershipRuntime>,
        refuse_pins: Arc<AtomicBool>,
    }

    impl Fixture {
        fn new() -> Self {
            let local = lease("relay-a", 1);
            let config = MembershipRuntimeConfig::new(
                "test",
                "incarnation",
                &local.lease.node_id,
                &local.lease.boot_id,
                PrivateEndpointPolicy::private_ip_only(),
                Duration::from_secs(60),
                Duration::from_secs(20),
                Duration::from_secs(5),
                Duration::from_secs(2),
                Duration::from_secs(1),
            )
            .unwrap()
            .with_local_spki_sha256(identity(&local).spki_sha256)
            .unwrap();
            let (roster, view) = watch::channel(vec![local.clone()]);
            let (published, pins) = watch::channel(Vec::new());
            let refuse_pins = Arc::new(AtomicBool::new(false));
            let refuse = refuse_pins.clone();
            let runtime = runtime(
                Box::new(move || {
                    let rows = view.borrow().clone();
                    Box::pin(async move { Ok(rows) })
                }),
                local.lease.clone(),
                config,
                Box::new(move |peers| {
                    if !peers.is_empty() && refuse.load(Ordering::Acquire) {
                        return Err(AuthorityError::InvalidTrustBundle);
                    }
                    published.send_replace(peers.to_vec());
                    Ok(())
                }),
            )
            .unwrap();
            Self {
                local,
                roster,
                pins,
                runtime,
                refuse_pins,
            }
        }

        async fn install(&self, peer: &LivePeerLease) -> Result<(), MembershipRuntimeError> {
            self.roster
                .send_replace(vec![self.local.clone(), peer.clone()]);
            self.runtime.reconcile_once().await.map(|_| ())
        }
    }

    #[tokio::test]
    async fn redis_membership_binds_boot_and_spki_and_reconciles_renewal_and_replacement() {
        let f = Fixture::new();
        let mut peer = lease("relay-b", 2);
        f.install(&peer).await.unwrap();
        assert_eq!(f.pins.borrow().len(), 2);
        assert_eq!(f.runtime.verified_peer_route_targets().len(), 2);
        let original = identity(&peer);
        let mut wrong = original.clone();
        wrong.boot_id = "other-boot".into();
        assert!(f.runtime.verified_peer_binding(&wrong).is_err());
        assert!(f.runtime.admit_peer(wrong).await.is_err());
        let mut wrong = original.clone();
        wrong.spki_sha256 = identity(&f.local).spki_sha256;
        assert!(f.runtime.admit_peer(wrong).await.is_err());
        let admission = f.runtime.admit_peer(original.clone()).await.unwrap();
        let first = f.runtime.snapshot();
        f.install(&peer).await.unwrap();
        let second = f.runtime.snapshot();
        assert!(second.checkpoint_version > first.checkpoint_version);
        assert_eq!(first.memberships, second.memberships);
        peer.version += 1;
        peer.expires_at_millis += 500;
        f.install(&peer).await.unwrap();
        assert!(!admission.cancellation().is_cancelled());

        // A recycled certificate alone cannot carry an old boot's authority.
        peer.version += 1;
        peer.lease.boot_id = "successor-boot".into();
        f.install(&peer).await.unwrap();
        assert!(admission.cancellation().is_cancelled());
        assert!(f.runtime.verified_peer_binding(&original).is_err());
        let successor = f.runtime.admit_peer(identity(&peer)).await.unwrap();
        f.roster.send_replace(vec![f.local.clone()]);
        f.runtime.reconcile_once().await.unwrap();
        assert!(successor.cancellation().is_cancelled());
        assert_eq!(f.pins.borrow().len(), 1);
        assert_eq!(f.runtime.verified_peer_route_targets().len(), 1);
        assert!(f.runtime.membership_snapshot_of("relay-b").is_none());
        assert!(
            f.install(&peer).await.is_err(),
            "replayed a withdrawn lease"
        );
        assert!(f.pins.borrow().is_empty());
        peer.version += 1;
        f.install(&peer).await.unwrap();
        assert!(f.runtime.verified_peer_binding(&identity(&peer)).is_ok());
    }

    #[tokio::test]
    async fn redis_membership_rejects_mutations_and_unapproved_certificates_before_publishing() {
        let f = Fixture::new();
        let peer = lease("relay-b", 8);
        f.install(&peer).await.unwrap();
        let mut changed = peer.clone();
        changed.expires_at_millis += 100;
        assert!(f.install(&changed).await.is_err());
        assert!(f.pins.borrow().is_empty());
        assert!(f.runtime.verified_peer_route_targets().is_empty());
        changed.version = 7;
        assert!(f.install(&changed).await.is_err());
        changed.version = 9;
        changed.lease.certificate_der = f.local.lease.certificate_der.clone();
        assert!(f.install(&changed).await.is_err());
        changed.lease.certificate_der = peer.lease.certificate_der.clone();
        changed.lease.endpoint.set_port(443);
        assert!(
            f.install(&changed).await.is_err(),
            "policy disallows this port"
        );
        assert!(f.pins.borrow().is_empty());
        changed.version += 1;
        changed.lease.endpoint = peer.lease.endpoint;
        changed.lease.server_name = "incorrect.example".to_owned();
        assert!(f.install(&changed).await.is_err());
        assert!(f.pins.borrow().is_empty());
    }

    #[tokio::test]
    async fn redis_membership_limits_expiry_and_requires_this_exact_local_boot() {
        let f = Fixture::new();
        let mut peer = lease("relay-b", 2);
        f.install(&peer).await.unwrap();
        assert!(
            f.pins
                .borrow()
                .iter()
                .all(|pin| pin.expires_at_millis <= peer.expires_at_millis - 1_000)
        );
        peer.version += 1;
        peer.expires_at_millis = Utc::now().timestamp_millis();
        f.install(&peer).await.unwrap();
        assert_eq!(f.runtime.readiness(), MembershipReadiness::Ready);
        assert_eq!(f.pins.borrow().len(), 1);
        assert!(f.runtime.verified_peer_binding(&identity(&peer)).is_err());

        let mut replaced = f.local.clone();
        replaced.version = 4;
        replaced.lease.boot_id = "replacement".into();
        f.roster.send_replace(vec![replaced]);
        assert!(f.runtime.reconcile_once().await.is_err());
        assert!(f.pins.borrow().is_empty());
        assert!(f.runtime.verified_peer_route_targets().is_empty());
        f.roster.send_replace(vec![lease("relay-a", 5)]);
        assert!(f.runtime.reconcile_once().await.is_err());
        assert_ne!(f.runtime.readiness(), MembershipReadiness::Ready);
    }

    #[tokio::test]
    async fn redis_membership_withdraws_pins_and_admissions_on_tls_failure_or_shutdown() {
        let f = Fixture::new();
        let handle = f.runtime.start().await.unwrap();
        let peer = lease("relay-b", 2);
        f.install(&peer).await.unwrap();
        let admitted = f.runtime.admit_peer(identity(&peer)).await.unwrap();
        f.refuse_pins.store(true, Ordering::Release);
        assert!(f.install(&peer).await.is_err());
        assert!(admitted.cancellation().is_cancelled());
        assert!(f.pins.borrow().is_empty());
        assert!(f.runtime.verified_peer_route_targets().is_empty());
        f.refuse_pins.store(false, Ordering::Release);
        f.install(&peer).await.unwrap();
        let admitted = f.runtime.admit_peer(identity(&peer)).await.unwrap();
        handle.shutdown().await.unwrap();
        assert!(admitted.cancellation().is_cancelled());
        assert!(f.pins.borrow().is_empty());
        assert!(f.runtime.verified_peer_route_targets().is_empty());
    }

    #[tokio::test]
    async fn redis_membership_bounds_history_across_more_than_a_full_roster_of_replacements() {
        let f = Fixture::new();
        for i in 0..=MAX_MEMBERSHIP_RECORDS {
            let peer = lease(&format!("host-{i}"), (i + 2) as u64);
            f.install(&peer).await.unwrap();
            assert_eq!(f.runtime.version_state().node_versions.len(), 2);
            assert_eq!(f.runtime.verified_peer_route_targets().len(), 2);
        }
        let too_many = vec![f.local.clone(); MAX_MEMBERSHIP_RECORDS + 1];
        f.roster.send_replace(too_many);
        assert!(f.runtime.reconcile_once().await.is_err());
        assert!(f.pins.borrow().is_empty());
    }
}
