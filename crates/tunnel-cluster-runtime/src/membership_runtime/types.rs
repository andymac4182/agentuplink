use std::{
    collections::BTreeSet, error::Error, fmt, future::Future, pin::Pin, sync::Arc, time::Duration,
};
use tokio::sync::watch;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tunnel_catalog::{SharedCatalog, SignedMembershipRecord as CatalogMembershipRecord};
use tunnel_cluster::membership::{
    MAX_AUTHORIZED_NODES, MAX_RECORD_BYTES, MembershipError, MembershipPolicy,
    PrivateEndpointPolicy,
};

use crate::{config::ClusterConfig, membership_version_state::MembershipVersionStateStoreError};

/// The largest checkpoint request/response body accepted by this runtime.
pub const MAX_CHECKPOINT_BYTES: usize = MAX_RECORD_BYTES;
/// The largest operator authority endpoint accepted by the HTTP adapter.
pub const MAX_AUTHORITY_ENDPOINT_BYTES: usize = 2_048;
/// A checkpoint authority request never waits longer than this value unless a
/// stricter deployment value is configured.
pub const MAX_CHECKPOINT_REQUEST_TIMEOUT: Duration = Duration::from_secs(2);
/// A local membership-fence write is small and bounded.  If the filesystem
/// does not complete within this deadline the runtime remains unready while it
/// joins the still-running blocking task before another reconcile can start.
pub const MAX_MEMBERSHIP_PERSISTENCE_TIMEOUT: Duration = Duration::from_secs(2);
/// A reconciliation pass may never retain more than this many records.
pub const MAX_MEMBERSHIP_RECORDS: usize = MAX_AUTHORIZED_NODES;
/// Consecutive reconcile passes that must each conclude
/// [`MembershipUnreadyReason::MissingLocalKey`] before this relay surrenders
/// the device ownership it holds (task row M7-C181). The same count confirms
/// a checkpoint that omits this node entirely (M7-C182, case (a)).
///
/// **Coordinator decision under the owner's delegation (2026-09-27).** Two:
/// the pass that first observes the condition, and one independent
/// confirming pass. One pass is never enough, so a single bad read of a
/// record cannot close a fleet of device sessions. The confirming pass is
/// the next completed pass, so the surrender starts **no later than** about
/// one reconcile interval (1 to 5 s by configuration) after the first
/// observation -- an upper bound, not a guaranteed gap: a pass woken early
/// by a membership notification can confirm sooner, and a slow or failing
/// authority can delay it (a failure resets the count). No minimum elapsed
/// time is added: the two passes each fetch a fresh nonce-bound checkpoint
/// and re-read the catalog, so the confirmation is independent evidence
/// whatever the gap, and the publish race that *does* need time to settle is
/// handled separately ([`SurrenderBounds::local_record_below_minimum`]). Any
/// pass that concludes anything else -- `Ready`, a transient read or
/// checkpoint failure, an expiry -- resets the count, so the surrender can
/// only ever be later than this bound, never earlier.
pub const OWN_KEY_SURRENDER_CONFIRMATIONS: u32 = 2;

/// Why this relay must give up the device ownership it holds while its
/// membership is unready (M7-C181, M7-C182, M7-C184).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OwnershipSurrenderCause {
    /// This relay's own verified record no longer approves the key it
    /// serves, confirmed by [`OWN_KEY_SURRENDER_CONFIRMATIONS`] passes
    /// (M7-C181).
    OwnKeyRetired,
    /// A fresh signed checkpoint does not name this node at all: a signed
    /// removal, confirmed by [`OWN_KEY_SURRENDER_CONFIRMATIONS`] passes
    /// (M7-C182, case (a)).
    NodeRemoved,
    /// The checkpoint names this node, but no verified record for it reaches
    /// the checkpoint's minimum version, and that has persisted for
    /// [`SurrenderBounds::local_record_below_minimum`] (M7-C182, case (b)).
    LocalRecordBelowMinimum,
    /// Membership has been unready for a reason other than an unreachable
    /// catalog for [`SurrenderBounds::prolonged_unready`] (M7-C184).
    ProlongedUnready,
}

impl OwnershipSurrenderCause {
    /// A bounded, payload-free diagnostic label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::OwnKeyRetired => "own_key_retired",
            Self::NodeRemoved => "node_removed",
            Self::LocalRecordBelowMinimum => "local_record_below_minimum",
            Self::ProlongedUnready => "prolonged_unready",
        }
    }
}

/// The time-based ownership surrender bounds (M7-C182, M7-C184).
///
/// Both are derived from configuration by [`SurrenderBounds::derive`]; the
/// field-level documents give the reasoning. Tests may shorten them.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SurrenderBounds {
    /// How long a local record below the checkpoint's minimum version must
    /// persist before it is treated as a removal (M7-C182, case (b)).
    ///
    /// **Coordinator decision under the owner's delegation (2026-09-27).**
    /// One membership record lifetime plus the accepted clock skew (60 s +
    /// 5 s = 65 s at the configured maximum). No record at the minimum is
    /// what a publish race produces: the authority's checkpoint names the
    /// node at a version whose record has not reached Redis yet. A
    /// publisher that is alive re-signs within one record lifetime, so a
    /// gap still present after a whole lifetime plus skew is not a race in
    /// flight but a publisher that is not going to publish this node. (A
    /// record that is in Redis but below the minimum fails verification and
    /// is `MembershipRejected`, bounded by `prolonged_unready` instead.)
    pub local_record_below_minimum: Duration,
    /// How long membership may stay unready, for any reason except an
    /// unreachable catalog, before ownership is surrendered (M7-C184).
    ///
    /// **Coordinator decision under the owner's delegation (2026-09-27).**
    /// The longest owner lease (30 s) plus a margin of one record lifetime
    /// plus skew (65 s): 95 s at the configured maxima. The lease term is
    /// the point of the rule -- a relay that stopped renewing would have lost
    /// every device within one lease, so an unready relay that keeps
    /// renewing should not hold them much longer than that. The margin keeps
    /// the rule clear of every routine signed-evidence window: a missed
    /// re-sign or a publish race heals within one record lifetime plus skew,
    /// the default rekey convergence hold is the same 65 s and never makes
    /// the relay unready, and every more specific rule (M7-C181, M7-C182)
    /// fires first. Time while the catalog is unreachable does not count:
    /// the relay cannot renew leases then, so they lapse on their own. Nor
    /// does time inside a shared control-plane outage -- the checkpoint
    /// authority unreachable, or the publisher no longer re-signing any
    /// record -- which leaves every relay equally unready, so a surrender
    /// would only move devices between relays that cannot serve them
    /// (M7-C186).
    pub prolonged_unready: Duration,
}

impl SurrenderBounds {
    /// Derive both bounds from the membership record lifetime, the accepted
    /// clock skew, and the longest owner lease.
    #[must_use]
    pub fn derive(membership_record_lifetime: Duration, max_clock_skew: Duration) -> Self {
        let local_record_below_minimum = membership_record_lifetime.saturating_add(max_clock_skew);
        Self {
            local_record_below_minimum,
            prolonged_unready: crate::clock::MAX_OWNER_LEASE
                .saturating_add(local_record_below_minimum),
        }
    }
}

/// Which local-membership gap a reconcile pass concluded (M7-C182).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum LocalMembershipGap {
    /// The fresh checkpoint does not name this node.
    NodeOmitted,
    /// The checkpoint names this node, but no verified record for it reaches
    /// the checkpoint's minimum version.
    BelowMinimum,
}

/// Boxed async boundary used by the injectable authority and catalog source.
pub type MembershipFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// A fresh nonce and deployment identity sent to the external checkpoint
/// authority.  The nonce is generated by the relay process and is never read
/// from Redis.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CheckpointRequest {
    pub deployment_id: String,
    pub deployment_incarnation: String,
    pub nonce: String,
}

impl CheckpointRequest {
    pub(super) fn validate(&self) -> Result<(), CheckpointAuthorityError> {
        if self.deployment_id.trim().is_empty()
            || self.deployment_id.len() > 128
            || self.deployment_incarnation.trim().is_empty()
            || self.deployment_incarnation.len() > 128
            || self
                .deployment_id
                .bytes()
                .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
            || self
                .deployment_incarnation
                .bytes()
                .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
            || self.nonce.len() < 16
            || self.nonce.len() > 128
            || !self
                .nonce
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return Err(CheckpointAuthorityError::InvalidRequest);
        }
        Ok(())
    }
}

/// Opaque bounded response bytes returned by a checkpoint authority.
#[derive(Clone, Eq, PartialEq)]
pub struct CheckpointResponse {
    bytes: Vec<u8>,
}

impl fmt::Debug for CheckpointResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CheckpointResponse")
            .field("len", &self.bytes.len())
            .finish_non_exhaustive()
    }
}

impl CheckpointResponse {
    /// Build a response after applying the wire-size bound.  Signature and
    /// nonce validation remain the responsibility of [`MembershipVerifier`].
    pub fn new(bytes: Vec<u8>) -> Result<Self, CheckpointAuthorityError> {
        if bytes.is_empty() || bytes.len() > MAX_CHECKPOINT_BYTES {
            return Err(CheckpointAuthorityError::BodyTooLarge);
        }
        Ok(Self { bytes })
    }

    /// Return the signed checkpoint bytes for the pure verifier.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Consume the bounded response.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
}

/// Errors at the external checkpoint authority boundary.  The display form
/// intentionally excludes URLs, response bodies and transport details that
/// could contain credentials or operator payloads.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CheckpointAuthorityError {
    InvalidEndpoint,
    InvalidRequest,
    InvalidTrustBundle,
    InvalidClientIdentity,
    Transport,
    DeadlineExceeded,
    HttpStatus(u16),
    InvalidResponse,
    BodyTooLarge,
    Cancelled,
}

impl CheckpointAuthorityError {
    /// Whether this failure is a shared control-plane outage that every
    /// relay sees alike, rather than something about this relay (M7-C186).
    ///
    /// **Coordinator decision under the owner's delegation (2026-09-27).**
    /// Shared: the authority unreachable or failing -- a transport failure,
    /// a deadline, a 5xx, `408 Request Timeout`, `429 Too Many Requests`, or
    /// an unusable answer. Specific to this relay, so it counts toward the
    /// prolonged-unready surrender: any other 4xx (for example `401`/`403`
    /// refusing a decommissioned relay's client certificate -- exempting it
    /// would recreate M7-C181 through the authority) and this relay's own
    /// invalid endpoint, request or trust bundle. A TLS-level refusal of the
    /// client certificate surfaces as `Transport` and cannot be told apart
    /// from an unreachable authority, so it stays shared.
    #[must_use]
    pub const fn is_shared_outage(&self) -> bool {
        match self {
            Self::HttpStatus(status) => {
                !(*status >= 400 && *status < 500) || *status == 408 || *status == 429
            }
            Self::InvalidEndpoint
            | Self::InvalidRequest
            | Self::InvalidTrustBundle
            | Self::InvalidClientIdentity => false,
            Self::Transport
            | Self::DeadlineExceeded
            | Self::InvalidResponse
            | Self::BodyTooLarge
            | Self::Cancelled => true,
        }
    }
}

impl fmt::Display for CheckpointAuthorityError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidEndpoint => formatter.write_str("invalid checkpoint authority endpoint"),
            Self::InvalidRequest => formatter.write_str("invalid checkpoint authority request"),
            Self::InvalidTrustBundle => {
                formatter.write_str("invalid checkpoint authority trust bundle")
            }
            Self::InvalidClientIdentity => {
                formatter.write_str("invalid checkpoint authority client identity")
            }
            Self::Transport => formatter.write_str("checkpoint authority transport failed"),
            Self::DeadlineExceeded => formatter.write_str("checkpoint authority deadline exceeded"),
            Self::HttpStatus(status) => {
                write!(formatter, "checkpoint authority returned HTTP {status}")
            }
            Self::InvalidResponse => {
                formatter.write_str("checkpoint authority response was invalid")
            }
            Self::BodyTooLarge => {
                formatter.write_str("checkpoint authority response exceeded the size bound")
            }
            Self::Cancelled => formatter.write_str("checkpoint authority request was cancelled"),
        }
    }
}

impl Error for CheckpointAuthorityError {}

/// Injectable checkpoint authority boundary.  Implementations must return the
/// signed checkpoint bytes without verifying them; the runtime always applies
/// the operator-installed [`TrustedPublisherKey`] set afterwards.
pub trait CheckpointAuthority: Send + Sync {
    fn fetch_checkpoint<'a>(
        &'a self,
        request: CheckpointRequest,
    ) -> MembershipFuture<'a, Result<CheckpointResponse, CheckpointAuthorityError>>;
}

/// A typed membership-record source.  Redis-backed implementations should
/// return the signed opaque values from the catalog and must not deserialize or
/// trust them before this runtime verifies them.
pub trait MembershipRecordSource: Send + Sync {
    fn read_signed_memberships<'a>(
        &'a self,
    ) -> MembershipFuture<'a, Result<Vec<CatalogMembershipRecord>, MembershipSourceError>>;
}

/// Catalog read failures are kept separate from signature failures so readiness
/// and diagnostics can distinguish an unavailable authority from a rejected
/// record without exposing backend text.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MembershipSourceError {
    Catalog,
    TooManyRecords,
    InvalidRecordEnvelope,
    Cancelled,
}

impl fmt::Display for MembershipSourceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Catalog => formatter.write_str("membership catalog unavailable"),
            Self::TooManyRecords => {
                formatter.write_str("membership record count exceeded the bound")
            }
            Self::InvalidRecordEnvelope => {
                formatter.write_str("membership record envelope was invalid")
            }
            Self::Cancelled => formatter.write_str("membership catalog read was cancelled"),
        }
    }
}

impl Error for MembershipSourceError {}

/// Adapter for the authoritative catalog directory.  Each value is one
/// independently signed opaque membership record; the source does not merge,
/// deserialize, or verify records before the runtime's external checkpoint
/// and signed verifier gates run.
#[derive(Clone)]
pub struct CatalogMembershipSource {
    catalog: SharedCatalog,
}

impl CatalogMembershipSource {
    #[must_use]
    pub fn new(catalog: SharedCatalog) -> Self {
        Self { catalog }
    }
}

impl MembershipRecordSource for CatalogMembershipSource {
    fn read_signed_memberships<'a>(
        &'a self,
    ) -> MembershipFuture<'a, Result<Vec<CatalogMembershipRecord>, MembershipSourceError>> {
        Box::pin(async move {
            self.catalog
                .read_signed_memberships()
                .await
                .map_err(|error| {
                    // Name the typed catalog cause once: `Source(Catalog)`
                    // alone could not be attributed (found while diagnosing
                    // the M8-C46 process gate).  Catalog errors carry static
                    // detail strings, never record bytes or credentials.
                    tracing::warn!(?error, "signed membership directory read failed");
                    MembershipSourceError::Catalog
                })
        })
    }
}

/// A bounded source useful for an operator-owned directory adapter and focused
/// runtime tests.  It is intentionally explicit: it does not manufacture or
/// sign membership records.
#[derive(Clone, Default)]
pub struct StaticMembershipSource {
    /// The latest record set.  Whoever owns the directory publishes it with
    /// [`Self::replace`]; every read samples the latest publication whole.
    records: Arc<watch::Sender<Vec<CatalogMembershipRecord>>>,
}

impl StaticMembershipSource {
    pub fn new(records: Vec<CatalogMembershipRecord>) -> Result<Self, MembershipSourceError> {
        if records.len() > MAX_MEMBERSHIP_RECORDS {
            return Err(MembershipSourceError::TooManyRecords);
        }
        Ok(Self {
            records: Arc::new(watch::Sender::new(records)),
        })
    }

    pub async fn replace(
        &self,
        records: Vec<CatalogMembershipRecord>,
    ) -> Result<(), MembershipSourceError> {
        if records.len() > MAX_MEMBERSHIP_RECORDS {
            return Err(MembershipSourceError::TooManyRecords);
        }
        self.records.send_replace(records);
        Ok(())
    }
}

impl MembershipRecordSource for StaticMembershipSource {
    fn read_signed_memberships<'a>(
        &'a self,
    ) -> MembershipFuture<'a, Result<Vec<CatalogMembershipRecord>, MembershipSourceError>> {
        Box::pin(async move { Ok(self.records.borrow().clone()) })
    }
}

/// Runtime timing and identity policy.  It is separate from `ClusterConfig`
/// so tests and embedding callers can inject an already constructed verifier
/// policy while the production constructor can derive one from configuration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MembershipRuntimeConfig {
    pub deployment_id: String,
    pub deployment_incarnation: String,
    pub node_id: String,
    pub boot_id: String,
    /// SPKI digest observed from this relay's completed peer certificate.
    /// Production startup should provide it before bootstrap so a fresh boot
    /// cannot become ready merely because Redis contains a matching node ID.
    pub local_spki_sha256: Option<String>,
    pub membership_record_lifetime: Duration,
    pub membership_refresh: Duration,
    pub membership_reconcile: Duration,
    pub checkpoint_timeout: Duration,
    pub max_clock_skew: Duration,
    pub endpoint_policy: PrivateEndpointPolicy,
}

impl MembershipRuntimeConfig {
    /// Derive bounded runtime settings from the operator-provisioned cluster
    /// configuration.  The deployment incarnation remains an explicit input
    /// because it is persisted outside Redis and is not a cluster TOML secret.
    pub fn from_cluster_config(
        cluster: &ClusterConfig,
        node_id: impl Into<String>,
        boot_id: impl Into<String>,
        deployment_incarnation: impl Into<String>,
    ) -> Result<Self, MembershipRuntimeError> {
        cluster
            .validate()
            .map_err(|_| MembershipRuntimeError::InvalidConfiguration)?;
        let endpoint_policy = if cluster.endpoint_policy.allowed_hosts.is_empty() {
            if !cluster.endpoint_policy.allowed_server_names.is_empty() {
                return Err(MembershipRuntimeError::InvalidConfiguration);
            }
            PrivateEndpointPolicy {
                allowed_hosts: BTreeSet::new(),
                allowed_server_names: BTreeSet::new(),
                allowed_ports: cluster
                    .endpoint_policy
                    .allowed_ports
                    .iter()
                    .copied()
                    .collect(),
                require_private_ip: true,
            }
        } else {
            PrivateEndpointPolicy::allowlisted(
                cluster.endpoint_policy.allowed_hosts.clone(),
                cluster.endpoint_policy.allowed_server_names.clone(),
                cluster.endpoint_policy.allowed_ports.clone(),
            )
            .map_err(MembershipRuntimeError::Membership)?
        };
        Self::new(
            cluster.deployment_id.clone(),
            deployment_incarnation,
            node_id,
            boot_id,
            endpoint_policy,
            Duration::from_secs(cluster.membership_record_lifetime_seconds),
            Duration::from_secs(cluster.membership_refresh_seconds),
            Duration::from_secs(cluster.membership_reconcile_seconds),
            Duration::from_secs(cluster.checkpoint_timeout_seconds),
            Duration::from_secs(cluster.max_clock_skew_seconds),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new(
        deployment_id: impl Into<String>,
        deployment_incarnation: impl Into<String>,
        node_id: impl Into<String>,
        boot_id: impl Into<String>,
        endpoint_policy: PrivateEndpointPolicy,
        membership_record_lifetime: Duration,
        membership_refresh: Duration,
        membership_reconcile: Duration,
        checkpoint_timeout: Duration,
        max_clock_skew: Duration,
    ) -> Result<Self, MembershipRuntimeError> {
        let config = Self {
            deployment_id: deployment_id.into(),
            deployment_incarnation: deployment_incarnation.into(),
            node_id: node_id.into(),
            boot_id: boot_id.into(),
            local_spki_sha256: None,
            membership_record_lifetime,
            membership_refresh,
            membership_reconcile,
            checkpoint_timeout,
            max_clock_skew,
            endpoint_policy,
        };
        config.validate()?;
        Ok(config)
    }

    /// Bind readiness to the SPKI digest observed from the local peer TLS
    /// certificate.  The digest is a public pin, not a private key or a
    /// certificate payload.
    pub fn with_local_spki_sha256(
        mut self,
        spki_sha256: impl Into<String>,
    ) -> Result<Self, MembershipRuntimeError> {
        let spki_sha256 = spki_sha256.into();
        if !is_spki_digest(&spki_sha256) {
            return Err(MembershipRuntimeError::InvalidConfiguration);
        }
        self.local_spki_sha256 = Some(spki_sha256);
        Ok(self)
    }

    pub fn validate(&self) -> Result<(), MembershipRuntimeError> {
        if self.deployment_id.trim().is_empty()
            || self.deployment_id.len() > 128
            || self.deployment_incarnation.trim().is_empty()
            || self.deployment_incarnation.len() > 128
            || self.node_id.trim().is_empty()
            || self.node_id.len() > 128
            || self.boot_id.trim().is_empty()
            || self.boot_id.len() > 128
            || self
                .deployment_id
                .bytes()
                .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
            || self
                .local_spki_sha256
                .as_deref()
                .is_some_and(|spki| !is_spki_digest(spki))
            || self
                .deployment_incarnation
                .bytes()
                .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
            || self
                .node_id
                .bytes()
                .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
            || self
                .boot_id
                .bytes()
                .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
        {
            return Err(MembershipRuntimeError::InvalidConfiguration);
        }
        if self.membership_record_lifetime.is_zero()
            || self.membership_record_lifetime > Duration::from_secs(60)
            || self.membership_refresh.is_zero()
            || self.membership_refresh > Duration::from_secs(20)
            || self.membership_refresh > self.membership_record_lifetime
            || self.membership_reconcile.is_zero()
            || self.membership_reconcile > Duration::from_secs(5)
            || self.checkpoint_timeout.is_zero()
            || self.checkpoint_timeout > MAX_CHECKPOINT_REQUEST_TIMEOUT
            || self.max_clock_skew > tunnel_catalog::clock::MAX_CLUSTER_CLOCK_SKEW
        {
            return Err(MembershipRuntimeError::InvalidConfiguration);
        }
        Ok(())
    }

    pub(crate) fn verifier_policy(&self) -> Result<MembershipPolicy, MembershipRuntimeError> {
        let mut policy = MembershipPolicy::new(
            self.deployment_id.clone(),
            self.deployment_incarnation.clone(),
            self.endpoint_policy.clone(),
        )
        .map_err(MembershipRuntimeError::Membership)?;
        policy.max_record_lifetime = chrono::Duration::from_std(self.membership_record_lifetime)
            .map_err(|_| MembershipRuntimeError::InvalidConfiguration)?;
        policy.max_clock_skew = chrono::Duration::from_std(self.max_clock_skew)
            .map_err(|_| MembershipRuntimeError::InvalidConfiguration)?;
        policy
            .validate()
            .map_err(MembershipRuntimeError::Membership)
    }
}

/// Readiness is deliberately smaller than the internal error surface and safe
/// to expose from a health/readiness endpoint.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum MembershipReadiness {
    Starting,
    Ready,
    Unready(MembershipUnreadyReason),
}

/// Redacted readiness causes.  These contain no backend messages, URLs or
/// signed membership payloads.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum MembershipUnreadyReason {
    UnknownAuthority,
    CheckpointExpired,
    CatalogUnavailable,
    MembershipRejected,
    MissingLocalMembership,
    MissingLocalKey,
    PersistenceUnavailable,
    Cancelled,
}

impl MembershipReadiness {
    /// Every code [`Self::code`] can return, in a fixed order: the closed
    /// label set of the private metrics listener's
    /// `tunnel_relay_membership_readiness` series (task row M0-03).
    pub const CODES: [&'static str; 10] = [
        "starting",
        "ready",
        "unknown_authority",
        "checkpoint_expired",
        "catalog_unavailable",
        "membership_rejected",
        "missing_local_membership",
        "missing_local_key",
        "persistence_unavailable",
        "cancelled",
    ];

    /// The stable, payload-free code for this readiness: `starting`,
    /// `ready`, or the unready reason's [`MembershipUnreadyReason::code`].
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Starting => "starting",
            Self::Ready => "ready",
            Self::Unready(reason) => reason.code(),
        }
    }
}

impl MembershipUnreadyReason {
    /// The stable, payload-free code for this reason, as `serve` prints it
    /// on a failed bootstrap and the metrics listener labels it after one.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::UnknownAuthority => "unknown_authority",
            Self::CheckpointExpired => "checkpoint_expired",
            Self::CatalogUnavailable => "catalog_unavailable",
            Self::MembershipRejected => "membership_rejected",
            Self::MissingLocalMembership => "missing_local_membership",
            Self::MissingLocalKey => "missing_local_key",
            Self::PersistenceUnavailable => "persistence_unavailable",
            Self::Cancelled => "cancelled",
        }
    }

    /// Whether becoming unready for this reason must also withdraw this
    /// relay's approved peer SPKI pins (M7-C86).
    ///
    /// **Recorded owner decision (2026-09-16).** Withdrawing the pin set is
    /// the fail-closed answer when the *trust evidence itself* was rejected:
    /// an authority this relay cannot verify, a signed record that failed
    /// verification, or an expired checkpoint or key window. In those states
    /// the relay can no longer say which peer keys are approved, so it must
    /// approve none -- that is what makes a rogue-signed record fail closed
    /// in both directions (`m7_deployment_spki_replacement` phase 6).
    ///
    /// The remaining reasons are *local or transient*: this relay's own
    /// prerequisites are unmet, or an infrastructure read failed, while the
    /// signed peer keys it already verified are untouched. Withdrawing trust
    /// there turned one relay's transient local failure into a cluster-wide
    /// trust blackout (M7-C81, M7-C83). The decision is that those should
    /// retain the verified set and withdraw *readiness* instead.
    ///
    /// **Held: today every reason returns `true`.** Retaining regresses
    /// `verify-m7-trust-expiry` (M7-C86, M7-C131), so nothing is retained
    /// until that is understood. The reasons are split out now so that the
    /// labels are accurate and the retention is a one-line change here.
    #[must_use]
    pub const fn withdraws_peer_trust(self) -> bool {
        match self {
            // M7-C86 (the retention split) is held: until its trust-expiry
            // regression is understood, every unready reason withdraws the
            // pin set, exactly as before the split. The classification stays
            // named per reason so the split is a one-line decision to revisit.
            Self::UnknownAuthority
            | Self::MembershipRejected
            | Self::CheckpointExpired
            | Self::MissingLocalMembership
            | Self::MissingLocalKey
            | Self::CatalogUnavailable
            | Self::PersistenceUnavailable
            | Self::Cancelled => true,
        }
    }

    /// Whether time unready for this reason counts toward the
    /// prolonged-unready ownership surrender (M7-C184).
    ///
    /// Every reason counts except two. `CatalogUnavailable` is Redis being
    /// unreachable: the relay cannot renew owner leases then either, so they
    /// lapse on their own and a surrender would add nothing but a reason to
    /// close sessions on a transient. `Cancelled` is shutdown, which closes
    /// every session anyway.
    ///
    /// A pass is also excluded, whatever its reason, when it shows a shared
    /// control-plane outage (M7-C186): the checkpoint authority unreachable
    /// (`UnknownAuthority` from an authority error, not from a record signed
    /// by an unknown key), or a fresh checkpoint with no record for any node
    /// it names still inside its lifetime (the publisher has stopped). That
    /// is decided per pass in `count_surrender_evidence`, not here.
    #[must_use]
    pub const fn counts_toward_prolonged_unready(self) -> bool {
        !matches!(self, Self::CatalogUnavailable | Self::Cancelled)
    }
}

impl fmt::Display for MembershipUnreadyReason {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::UnknownAuthority => "unknown membership authority",
            Self::CheckpointExpired => "membership checkpoint expired",
            Self::CatalogUnavailable => "membership catalog unavailable",
            Self::MembershipRejected => "membership record rejected",
            Self::MissingLocalMembership => "local relay membership is unavailable",
            Self::MissingLocalKey => "local relay key is not approved",
            Self::PersistenceUnavailable => "membership version state persistence unavailable",
            Self::Cancelled => "membership runtime cancelled",
        })
    }
}

/// Runtime errors retain typed verifier failures for callers that need to
/// classify an admission rejection, while authority/catalog strings remain
/// intentionally redacted.
#[derive(Debug)]
pub enum MembershipRuntimeError {
    InvalidConfiguration,
    Authority(CheckpointAuthorityError),
    Source(MembershipSourceError),
    Membership(MembershipError),
    Persistence(MembershipVersionStateStoreError),
    PersistenceTimeout,
    NotReady,
    PeerRejected,
    CheckpointExpired,
    Cancelled,
    Join,
}

impl fmt::Display for MembershipRuntimeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfiguration => {
                formatter.write_str("invalid membership runtime configuration")
            }
            Self::Authority(error) => error.fmt(formatter),
            Self::Source(error) => error.fmt(formatter),
            Self::Membership(error) => error.fmt(formatter),
            Self::Persistence(error) => error.fmt(formatter),
            Self::PersistenceTimeout => {
                formatter.write_str("membership version state persistence timed out")
            }
            Self::NotReady => formatter.write_str("membership runtime is not ready"),
            Self::PeerRejected => formatter.write_str("peer membership is not currently trusted"),
            Self::CheckpointExpired => formatter.write_str("membership checkpoint expired"),
            Self::Cancelled => formatter.write_str("membership runtime cancelled"),
            Self::Join => formatter.write_str("membership task did not join cleanly"),
        }
    }
}

impl Error for MembershipRuntimeError {}

impl From<CheckpointAuthorityError> for MembershipRuntimeError {
    fn from(error: CheckpointAuthorityError) -> Self {
        Self::Authority(error)
    }
}

impl From<MembershipSourceError> for MembershipRuntimeError {
    fn from(error: MembershipSourceError) -> Self {
        Self::Source(error)
    }
}

/// A redacted directory entry suitable for diagnostics.  Endpoints and signed
/// bytes are intentionally absent; routing callers use the opaque verifier
/// binding returned by [`MembershipRuntime::admit_peer`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RedactedMembershipSnapshot {
    pub node_id: String,
    pub record_version: u64,
    pub publisher_key_id: String,
    pub key_ids: Vec<String>,
    pub spki_sha256: Vec<String>,
    pub valid_until: DateTime<Utc>,
}

/// A bounded, redacted status snapshot.  It contains identifiers and timing
/// facts only; no signed payload, endpoint, token, certificate or key material.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MembershipSnapshot {
    pub readiness: MembershipReadiness,
    pub generation: u64,
    pub checkpoint_version: Option<u64>,
    pub checkpoint_expires_at: Option<DateTime<Utc>>,
    pub trust_expires_at: Option<DateTime<Utc>>,
    /// Relay-process monotonic trust deadline. It is comparable with actor
    /// terminal events from the same process and avoids wall-clock mapping.
    pub trust_deadline_ms: Option<u64>,
    pub last_verified_at: Option<DateTime<Utc>>,
    pub membership_count: usize,
    pub active_peer_count: usize,
    pub memberships: Vec<RedactedMembershipSnapshot>,
}

/// How the current verified record for this relay treats one of its own
/// candidate SPKI digests.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LocalKeyApproval {
    /// The runtime is not Ready, so no local key is approved.
    NotReady,
    /// No current record for this node lists the key.
    Absent,
    /// The record lists the key as revoked.
    Revoked,
    /// The record lists the key, but not for this instant.
    OutsideWindow,
    /// The record approves the key now.
    Approved {
        /// The verified record version that approves it.
        record_version: u64,
    },
}

impl LocalKeyApproval {
    #[must_use]
    pub const fn is_approved(self) -> bool {
        matches!(self, Self::Approved { .. })
    }

    /// A bounded label for diagnostics.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::NotReady => "not_ready",
            Self::Absent => "absent",
            Self::Revoked => "revoked",
            Self::OutsideWindow => "outside_window",
            Self::Approved { .. } => "approved",
        }
    }
}

/// Why a switch of the locally served peer identity was refused.
#[derive(Debug)]
pub enum LocalServingSwitchError<E> {
    /// The digest is not a lower-case SHA-256 hex SPKI pin.
    InvalidDigest,
    /// The verified record does not approve the key now.
    NotApproved(LocalKeyApproval),
    /// The transport refused to install the identity.
    Install(E),
}

pub(super) fn is_spki_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}
