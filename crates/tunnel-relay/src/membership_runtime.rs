//! Runtime ownership of the signed M7 membership directory.
//!
//! The cluster crate contains the pure signature and version verifier.  This
//! module supplies the missing process boundary around it: a fresh checkpoint
//! is obtained from an operator-provisioned HTTPS authority, the opaque Redis
//! record is read through the catalog, and only then is a peer admitted.  The
//! runtime deliberately keeps no private signing material and never treats a
//! Redis value as a trust anchor.

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    error::Error,
    fmt,
    future::Future,
    net::IpAddr,
    pin::Pin,
    sync::{
        Arc, OnceLock, Weak,
        atomic::{AtomicBool, AtomicU8, Ordering},
    },
    time::{Duration, Instant},
};

use bytes::Bytes;
#[cfg(test)]
use chrono::Duration as ChronoDuration;
use chrono::{DateTime, Utc};
use http_body_util::{BodyExt, Full};
use hyper::{Method, Request, StatusCode, Uri, body::Incoming, client::conn::http1};
use hyper_util::rt::TokioIo;
use rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
use serde::{Deserialize, Serialize};
use tokio::{
    net::TcpStream,
    sync::{Notify, mpsc, oneshot, watch},
    task::JoinHandle,
};
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;
use tunnel_catalog::{SharedCatalog, SignedMembershipRecord as CatalogMembershipRecord};
use tunnel_cluster::membership::{
    MAX_AUTHORIZED_NODES, MAX_RECORD_BYTES, MembershipError, MembershipPolicy, MembershipVerifier,
    MembershipVersionState, PrivateEndpointPolicy, TrustedPublisherKey, VerifiedMembership,
    VerifiedPeerBinding,
};

use crate::{
    config::ClusterConfig,
    membership_version_state::{
        MembershipVersionStateStore, MembershipVersionStateStoreError, SaveTiming, elapsed_ms,
    },
    owner_task::OwnerTask,
    peer_runtime::peer_readiness::{PeerReadiness, PeerRouteTarget},
    redis_connection::{RedisTlsMaterialKind, read_material},
};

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
            prolonged_unready: crate::config::MAX_OWNER_LEASE
                .saturating_add(local_record_below_minimum),
        }
    }
}

/// Which local-membership gap a reconcile pass concluded (M7-C182).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum LocalMembershipGap {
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
    fn validate(&self) -> Result<(), CheckpointAuthorityError> {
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

    fn verifier_policy(&self) -> Result<MembershipPolicy, MembershipRuntimeError> {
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

/// Peer identity extracted from the completed mTLS handshake.  The runtime
/// never accepts this as authority by itself; it must match a verified record.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct PeerIdentity {
    pub node_id: String,
    pub boot_id: String,
    pub spki_sha256: String,
}

impl PeerIdentity {
    pub fn new(
        node_id: impl Into<String>,
        boot_id: impl Into<String>,
        spki_sha256: impl Into<String>,
    ) -> Self {
        Self {
            node_id: node_id.into(),
            boot_id: boot_id.into(),
            spki_sha256: spki_sha256.into(),
        }
    }
}

/// Why an already admitted peer was invalidated.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PeerInvalidationReason {
    TrustExpired,
    MembershipRevoked,
    MembershipChanged,
    AuthorityUnknown,
    PersistenceUnavailable,
    RuntimeCancelled,
}

impl PeerInvalidationReason {
    /// Every reason, for the conversion tests.
    #[cfg(test)]
    const ALL: [Self; 6] = [
        Self::TrustExpired,
        Self::MembershipRevoked,
        Self::MembershipChanged,
        Self::AuthorityUnknown,
        Self::PersistenceUnavailable,
        Self::RuntimeCancelled,
    ];

    /// The one encoding of a latched reason into the edge's atomic byte;
    /// `None` (nothing latched) is [`UNCLASSIFIED_REASON`].
    const fn encode(reason: Option<Self>) -> u8 {
        match reason {
            None => UNCLASSIFIED_REASON,
            Some(Self::TrustExpired) => 1,
            Some(Self::MembershipRevoked) => 2,
            Some(Self::MembershipChanged) => 3,
            Some(Self::AuthorityUnknown) => 4,
            Some(Self::PersistenceUnavailable) => 5,
            Some(Self::RuntimeCancelled) => 6,
        }
    }

    /// The inverse of [`Self::encode`]; a byte no reason encodes to cannot
    /// be stored and reads as unclassified.
    const fn decode(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::TrustExpired),
            2 => Some(Self::MembershipRevoked),
            3 => Some(Self::MembershipChanged),
            4 => Some(Self::AuthorityUnknown),
            5 => Some(Self::PersistenceUnavailable),
            6 => Some(Self::RuntimeCancelled),
            _ => None,
        }
    }
}

/// The byte of an edge on which no reason has been latched.
const UNCLASSIFIED_REASON: u8 = 0;

/// The state of one admission's invalidation edge.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AdmissionEdgeState {
    /// Admitted: no reason latched, token live.
    Live,
    /// The dispatcher latched its reason and has not cancelled the token
    /// yet.  The reason is already final.
    Invalidating(PeerInvalidationReason),
    /// The token is cancelled.  `None` is an unclassified cancellation: the
    /// peer was removed, or a holder of the bare token cancelled it.
    Cancelled(Option<PeerInvalidationReason>),
}

/// One admission's invalidation edge: the transport-compatible token and the
/// first reason latched for it, shared by the runtime's active-admission
/// table and every stream riding the admission.
#[derive(Clone)]
struct AdmissionEdge {
    token: CancellationToken,
    reason: Arc<AtomicU8>,
}

impl AdmissionEdge {
    /// A live edge over `token`.
    fn live(token: CancellationToken) -> Self {
        Self {
            token,
            reason: Arc::new(AtomicU8::new(UNCLASSIFIED_REASON)),
        }
    }

    fn reason(&self) -> Option<PeerInvalidationReason> {
        PeerInvalidationReason::decode(self.reason.load(Ordering::Acquire))
    }

    fn state(&self) -> AdmissionEdgeState {
        // The token is read first: a reason is latched before its token is
        // cancelled, so a cancelled token read here already has its reason.
        let cancelled = self.token.is_cancelled();
        match (cancelled, self.reason()) {
            (true, reason) => AdmissionEdgeState::Cancelled(reason),
            (false, Some(reason)) => AdmissionEdgeState::Invalidating(reason),
            (false, None) => AdmissionEdgeState::Live,
        }
    }

    /// Latch `reason` unless one is latched already; the first reason wins
    /// and is never replaced.
    fn latch(&self, reason: PeerInvalidationReason) -> bool {
        self.reason
            .compare_exchange(
                UNCLASSIFIED_REASON,
                PeerInvalidationReason::encode(Some(reason)),
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    /// The classified transition, `Live -> Invalidating -> Cancelled`: latch
    /// the reason, then cancel the token, so no observer of the cancelled
    /// token misses its reason.  On an edge that already has a reason the
    /// earlier reason stands.
    fn invalidate(&self, reason: PeerInvalidationReason) -> AdmissionEdgeState {
        self.latch(reason);
        self.token.cancel();
        self.state()
    }

    /// The unclassified transition, `Live -> Cancelled(None)`: cancel the
    /// token and latch nothing.
    fn close(&self) -> AdmissionEdgeState {
        self.token.cancel();
        self.state()
    }
}

/// Cancellation state for one authenticated peer admission.  The token
/// remains compatible with transport cancellation while the bounded reason
/// lets a caller distinguish signed trust expiry from an unrelated close.
/// The optional monotonic deadline is the admission's own signed trust
/// boundary; it lets a stream observer attribute a failure that arrives after
/// that boundary to expiry even when this process's invalidation dispatcher
/// has not run yet.
#[derive(Clone)]
pub struct PeerAdmissionCancellation {
    edge: AdmissionEdge,
    expires_at: Option<SharedAdmissionExpiry>,
}

/// The monotonic trust deadline of one admission, shared between the
/// runtime's active-admission table and every stream riding the admission.
///
/// It only ever moves when a successful reconcile re-binds an unchanged
/// admission to freshly verified signed evidence (M7-C80); it is never moved
/// earlier than a boundary already observed and never extended by a cache hit,
/// a late response or a clock correction.
///
/// The runtime's reconcile is its only writer: it publishes the monotonic
/// deadline and the signed boundary as one value, and every stream samples
/// the latest pair whole.
#[derive(Clone, Debug)]
struct SharedAdmissionExpiry(Arc<watch::Sender<(Instant, Option<DateTime<Utc>>)>>);

impl SharedAdmissionExpiry {
    fn new(expires_at: Instant, trust_expires_at: Option<DateTime<Utc>>) -> Self {
        Self(Arc::new(watch::Sender::new((expires_at, trust_expires_at))))
    }

    fn load(&self) -> (Instant, Option<DateTime<Utc>>) {
        *self.0.borrow()
    }

    fn get(&self) -> Instant {
        self.load().0
    }

    fn set(&self, expires_at: Instant, trust_expires_at: DateTime<Utc>) {
        self.0.send_replace((expires_at, Some(trust_expires_at)));
    }
}

impl PeerAdmissionCancellation {
    /// Construct an unclassified cancellation edge for providers that only
    /// expose the legacy token. MembershipRuntime uses the private reason
    /// cell populated by its invalidation dispatcher.  No deadline is known,
    /// so only an explicit trust-expiry invalidation counts as expiry.
    #[must_use]
    pub fn from_token(token: CancellationToken) -> Self {
        Self {
            edge: AdmissionEdge::live(token),
            expires_at: None,
        }
    }

    /// Construct an unclassified cancellation edge bound to one monotonic
    /// trust deadline.  Providers without an invalidation dispatcher can use
    /// this so a failure observed after the deadline is still attributed to
    /// trust expiry.
    #[must_use]
    pub fn from_token_with_deadline(token: CancellationToken, expires_at: Instant) -> Self {
        Self {
            edge: AdmissionEdge::live(token),
            expires_at: Some(SharedAdmissionExpiry::new(expires_at, None)),
        }
    }

    /// Model the reason-CAS-before-token-cancel interval without dispatching
    /// cancellation. Only receive-path tests may construct this intermediate state.
    #[cfg(test)]
    pub(crate) fn with_reason_for_test(self, reason: PeerInvalidationReason) -> Self {
        assert!(
            self.edge.latch(reason),
            "test admission reason is not already latched"
        );
        self
    }

    #[must_use]
    pub fn token(&self) -> CancellationToken {
        self.edge.token.clone()
    }

    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.edge.token.is_cancelled()
    }

    pub fn cancelled(&self) -> impl Future<Output = ()> + '_ {
        self.edge.token.cancelled()
    }

    /// The reason latched for this edge, if any.  It may be read before the
    /// token is cancelled (see `AdmissionEdgeState::Invalidating`).
    #[must_use]
    pub fn reason(&self) -> Option<PeerInvalidationReason> {
        self.edge.reason()
    }

    /// The edge's state: live, invalidating, or cancelled with its reason.
    #[must_use]
    pub(crate) fn state(&self) -> AdmissionEdgeState {
        self.edge.state()
    }

    /// Return the admission's monotonic trust deadline when the provider
    /// exposed one.  It is shared with the runtime's active-admission table,
    /// so it reads the current value: a successful reconcile that re-binds an
    /// unchanged admission to fresh signed evidence moves it later (M7-C80),
    /// and nothing else ever moves it.
    #[must_use]
    pub fn expires_at(&self) -> Option<Instant> {
        self.expires_at.as_ref().map(SharedAdmissionExpiry::get)
    }

    /// Return whether signed trust for this admission has ended.
    ///
    /// This is positive evidence, not absence: either the invalidation
    /// dispatcher recorded `TrustExpired` for this edge, or the admission's
    /// own monotonic deadline has passed before the dispatcher ran.  The peer
    /// relay enforces the same signed boundary and may reset or end a pooled
    /// stream first; the observer of that failure must still attribute it to
    /// the earlier trust deadline rather than to a generic transport close.
    /// An explicit different invalidation reason is never reinterpreted as
    /// expiry.
    #[must_use]
    pub fn trust_expired(&self) -> bool {
        match self.state() {
            AdmissionEdgeState::Invalidating(reason)
            | AdmissionEdgeState::Cancelled(Some(reason)) => {
                reason == PeerInvalidationReason::TrustExpired
            }
            AdmissionEdgeState::Live | AdmissionEdgeState::Cancelled(None) => self
                .expires_at()
                .is_some_and(|deadline| Instant::now() >= deadline),
        }
    }
}

/// Callback invoked after the peer token has been cancelled.  Callback input
/// is limited to the handshake identity and a bounded reason.
pub type PeerInvalidationCallback = Arc<dyn Fn(PeerIdentity, PeerInvalidationReason) + Send + Sync>;

/// A monotonic deadline attached to one admission.  It is never extended by a
/// Redis cache hit, a late HTTP response or a wall-clock correction; only a
/// successful reconcile re-binding the admission to freshly verified signed
/// evidence for the same key moves it, and never earlier (M7-C80).
#[derive(Clone, Copy, Debug)]
pub struct AdmissionDeadline {
    started_at: Instant,
    expires_at: Instant,
    trust_expires_at: DateTime<Utc>,
}

impl AdmissionDeadline {
    #[must_use]
    pub fn started_at(&self) -> Instant {
        self.started_at
    }

    #[must_use]
    pub fn expires_at(&self) -> Instant {
        self.expires_at
    }

    #[must_use]
    pub fn trust_expires_at(&self) -> DateTime<Utc> {
        self.trust_expires_at
    }

    #[must_use]
    pub fn is_expired(&self) -> bool {
        Instant::now() >= self.expires_at
    }

    #[must_use]
    pub fn remaining(&self) -> Duration {
        self.expires_at.saturating_duration_since(Instant::now())
    }
}

/// Evidence returned after an mTLS peer identity is matched to the current
/// signed directory.  The cancellation token is cancelled on expiry,
/// revocation, record replacement or runtime shutdown.
#[derive(Clone)]
pub struct PeerAdmission {
    identity: PeerIdentity,
    binding: VerifiedPeerBinding,
    deadline: AdmissionDeadline,
    invalidation: AdmissionEdge,
    expiry: SharedAdmissionExpiry,
}

impl fmt::Debug for PeerAdmission {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PeerAdmission")
            .field("identity", &self.identity)
            .field("deadline", &self.deadline)
            .field("cancelled", &self.invalidation.token.is_cancelled())
            .finish_non_exhaustive()
    }
}

impl PeerAdmission {
    #[must_use]
    pub fn identity(&self) -> &PeerIdentity {
        &self.identity
    }

    /// Opaque verified binding for the peer transport policy.
    #[must_use]
    pub fn binding(&self) -> &VerifiedPeerBinding {
        &self.binding
    }

    /// The admission's current deadline, read through the same shared cell
    /// its streams read, so a clone never reports a boundary the runtime has
    /// since re-bound (M7-C80).
    #[must_use]
    pub fn deadline(&self) -> AdmissionDeadline {
        let (expires_at, trust_expires_at) = self.expiry.load();
        AdmissionDeadline {
            started_at: self.deadline.started_at,
            expires_at,
            trust_expires_at: trust_expires_at.unwrap_or(self.deadline.trust_expires_at),
        }
    }

    /// Return the token, its live invalidation cause, and the admission's
    /// monotonic trust deadline as one bounded value.
    #[must_use]
    pub fn cancellation(&self) -> PeerAdmissionCancellation {
        PeerAdmissionCancellation {
            edge: self.invalidation.clone(),
            expires_at: Some(self.expiry.clone()),
        }
    }

    #[must_use]
    pub fn is_invalidated(&self) -> bool {
        self.invalidation.token.is_cancelled()
    }
}

/// Whether admitting a peer changed the set of active peers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Admitted {
    Newly,
    /// The peer was active under the same record and binding.
    Again,
}

#[derive(Clone)]
struct ActivePeer {
    admission: PeerAdmission,
    record_version: u64,
}

/// What a pass that verified a checkpoint records about it, as one value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct VerifiedCheckpoint {
    version: u64,
    expires_at: DateTime<Utc>,
    verified_at: DateTime<Utc>,
}

/// The signed trust boundary of a `Ready` pass and its monotonic deadline,
/// as one value: neither exists without the other.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct TrustWindow {
    expires_at: DateTime<Utc>,
    deadline: Instant,
}

/// What the passes so far have verified.  A trust window exists only with
/// the checkpoint evidence of some pass, so it lives in the variant that has
/// both.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum VerifiedEvidence {
    /// No pass has verified a checkpoint.
    Unverified,
    /// A pass verified a checkpoint; none has concluded `Ready`.
    Checkpoint(VerifiedCheckpoint),
    /// Some pass concluded `Ready`.  `checkpoint` is the last one verified,
    /// by that pass or by a later one that concluded unready; `trust` is the
    /// window of the last `Ready` pass.
    Trusted {
        checkpoint: VerifiedCheckpoint,
        trust: TrustWindow,
    },
}

impl VerifiedEvidence {
    /// A pass verified `checkpoint` and concluded unready: the checkpoint
    /// evidence is replaced and an existing trust window is left as it was.
    fn checkpoint_verified(self, checkpoint: VerifiedCheckpoint) -> Self {
        match self {
            Self::Unverified | Self::Checkpoint(_) => Self::Checkpoint(checkpoint),
            Self::Trusted { trust, .. } => Self::Trusted { checkpoint, trust },
        }
    }

    /// A pass verified `checkpoint` and concluded `Ready` with `trust`.
    fn ready(self, checkpoint: VerifiedCheckpoint, trust: TrustWindow) -> Self {
        match self {
            Self::Unverified | Self::Checkpoint(_) | Self::Trusted { .. } => {
                Self::Trusted { checkpoint, trust }
            }
        }
    }

    fn checkpoint(self) -> Option<VerifiedCheckpoint> {
        match self {
            Self::Unverified => None,
            Self::Checkpoint(checkpoint) | Self::Trusted { checkpoint, .. } => Some(checkpoint),
        }
    }

    fn trust(self) -> Option<TrustWindow> {
        match self {
            Self::Unverified | Self::Checkpoint(_) => None,
            Self::Trusted { trust, .. } => Some(trust),
        }
    }
}

/// The membership state, owned by the one membership task.
#[derive(Clone)]
struct RuntimeState {
    /// Shared with the published snapshots; replaced, never mutated in
    /// place, while a snapshot still holds it.
    verifier: Arc<MembershipVerifier>,
    readiness: MembershipReadiness,
    generation: u64,
    /// The checkpoint and trust-window evidence of the passes so far.
    evidence: VerifiedEvidence,
    active_peers: BTreeMap<PeerIdentity, ActivePeer>,
    callback: Option<PeerInvalidationCallback>,
    last_persisted_version_state: Option<MembershipVersionState>,
    /// Consecutive completed reconcile passes that each concluded this
    /// relay's served key is not approved by its own verified record
    /// (`MissingLocalKey`). Reset by any pass that concludes otherwise
    /// (M7-C181).
    own_key_missing_passes: u32,
    /// Consecutive completed passes whose fresh checkpoint did not name this
    /// node (M7-C182, case (a)). Reset by any pass that concludes otherwise.
    node_omitted_passes: u32,
    /// When the current run of consecutive passes that each found this
    /// node's record below the checkpoint's minimum began, and how long that
    /// run has been confirmed for: from its first pass to its latest pass
    /// (M7-C182, case (b)). Measured between completed passes, so it grows
    /// only on evidence, never on the absence of a pass.
    below_minimum_since: Option<Instant>,
    below_minimum_persisted: Duration,
    /// Unready time confirmed by consecutive passes that each concluded an
    /// unready reason other than an unreachable catalog (M7-C184). Reset by
    /// a `Ready` pass. An interval with an unreachable-catalog pass at either
    /// end adds nothing.
    prolonged_unready: Duration,
    /// When the most recent completed pass concluded, if it concluded an
    /// unready reason that counts toward [`Self::prolonged_unready`].
    last_counted_unready_pass: Option<Instant>,
    /// The time-based surrender bounds (M7-C182, M7-C184).
    surrender_bounds: SurrenderBounds,
}

/// The rolling bootstrap decision precedes the first supervisor pass.
/// Keep both the readiness reason and the more specific log code.
#[derive(Clone, Copy)]
pub(crate) struct BootstrapFailure {
    reason: MembershipUnreadyReason,
    pub(crate) cause: &'static str,
}

/// A cancellable, joined membership reconciliation task.
pub struct MembershipRuntimeHandle {
    /// Completed startup passes refused solely for a version without a digest.
    pub(crate) missing_digest_passes: u32,
    pub(crate) bootstrap_failure: Option<BootstrapFailure>,
    cancellation: CancellationToken,
    task: JoinHandle<Result<(), MembershipRuntimeError>>,
}

impl fmt::Debug for MembershipRuntimeHandle {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MembershipRuntimeHandle")
            .field("cancelled", &self.cancellation.is_cancelled())
            .field("finished", &self.task.is_finished())
            .finish()
    }
}

impl MembershipRuntimeHandle {
    /// Decide whether the relay may start serving on this runtime.
    /// A rolling bootstrap refusal survives supervisor recovery. A successful
    /// bootstrap still requires current, unexpired readiness. For ongoing
    /// health after startup, use [`MembershipRuntime::readiness`].
    #[must_use]
    pub fn startup_readiness(&self, runtime: &MembershipRuntime) -> MembershipReadiness {
        match self.bootstrap_failure {
            Some(failure) => MembershipReadiness::Unready(failure.reason),
            None => runtime.readiness(),
        }
    }

    /// Request cancellation and await the supervisor task to completion.
    ///
    /// This is intentionally an unbounded, joined final shutdown.  A
    /// reconciliation pass can be awaiting the local version-fence
    /// `spawn_blocking` write; Tokio cannot cancel that blocking task, and
    /// dropping this handle would detach the supervisor while the write still
    /// owns the store.  Callers that have a wall-clock cleanup deadline must
    /// retain this handle and report a deadline overrun after this join rather
    /// than wrapping this consuming method in an abortable timeout.
    pub async fn shutdown(self) -> Result<(), MembershipRuntimeError> {
        self.cancellation.cancel();
        self.task.await.map_err(|_| MembershipRuntimeError::Join)?
    }

    /// Request cancellation without waiting.  Call [`Self::shutdown`] when a
    /// joined task is required by the embedding supervisor.
    pub fn cancel(&self) {
        self.cancellation.cancel();
    }

    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.task.is_finished()
    }
}

/// How many commands may wait for the membership owner task.  A caller waits
/// while the queue is full.
const MEMBERSHIP_COMMAND_QUEUE: usize = 64;

/// How many reconcile and identity-switch requests the owner holds behind the
/// reconciliation pass in flight.  At this bound the owner stops taking
/// commands until that pass completes, so further callers wait in the bounded
/// command queue instead.
const MAX_GATED_COMMANDS: usize = 16;

/// Process-local M7 membership state and reconciliation supervisor.
///
/// One owning task holds the mutable membership state.  Every mutation is a
/// command on a bounded queue and is answered only after the owner has
/// published the immutable snapshot that reflects it, so a caller reads its
/// own write.  Reads never reach the owner: they sample the latest published
/// snapshot and compute trust expiry themselves from its deadlines, at the
/// instant of the read.
pub struct MembershipRuntime {
    shared: Arc<Shared>,
    owner: OwnerTask<Command>,
    started: AtomicBool,
}

/// What the runtime handle, its owning task and a reconciliation pass share.
/// The owning task alone writes the two published values. An opt-in relay
/// can also register one weak readiness observer before startup.
struct Shared {
    config: MembershipRuntimeConfig,
    catalog: Arc<dyn MembershipRecordSource>,
    authority: Arc<dyn CheckpointAuthority>,
    cancellation: CancellationToken,
    wake: Notify,
    version_store: Option<Arc<MembershipVersionStateStore>>,
    /// The SPKI digest this process currently presents on new peer
    /// handshakes, and therefore the one its readiness is bound to.  Starts
    /// at `config.local_spki_sha256`; only
    /// [`MembershipRuntime::switch_local_serving_spki`] changes it, as a
    /// command of the owning task that no reconciliation pass overlaps, and
    /// only to a key the verified record approves now (task rows M8-C28,
    /// M8-C45).  The owning task is the only writer; readers sample the
    /// latest published digest.
    local_serving_spki: watch::Sender<Option<String>>,
    /// The latest membership state, published by the owning task after every
    /// change.
    published: watch::Sender<Arc<PublishedState>>,
    /// Only for rebalancing. A watch receiver can miss a complete
    /// unready/ready pair, so the publisher marks the interruption.
    settling: OnceLock<Weak<PeerReadiness>>,
    /// A reader saw, at its own read instant, an expiry the owning task has
    /// not applied yet.  The owner applies it and dispatches the
    /// invalidations; the reader has already answered from the deadline.
    expiry_observed: Arc<Notify>,
    /// The version fences read from the durable store at construction, which
    /// the owning task starts from.
    persisted_at_start: Option<MembershipVersionState>,
}

/// Whether the task that owns the membership state can still change it.
///
/// Carries no payload.  Once it leaves `Live` it never returns: the owning
/// task is started once per runtime, so a runtime whose owner has ended
/// answers every later admit, reconcile and identity switch `Cancelled` and
/// reads not-ready for the rest of the process.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MembershipOwnerState {
    /// The owning task is running, or no caller has started it yet.
    Live,
    /// The owning task was dropped without a panic: its Tokio runtime shut
    /// down underneath a runtime handle that is still held.
    Stopped,
    /// The owning task panicked (an invalidation callback that panics).
    Failed,
}

impl MembershipOwnerState {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Live => "live",
            Self::Stopped => "stopped",
            Self::Failed => "failed",
        }
    }
}

/// The immutable membership state readers sample.
struct PublishedState {
    /// Whether the owning task can still change this state.  Anything but
    /// `Live` is published together with `Unready(Cancelled)` and no
    /// admission, and is the last value ever published.
    owner: MembershipOwnerState,
    verifier: Arc<MembershipVerifier>,
    /// The readiness the owning task last installed.  A reader that must
    /// honour trust expiry uses [`Self::view_at`] instead.
    readiness: MembershipReadiness,
    generation: u64,
    evidence: VerifiedEvidence,
    /// The version fences in force: the verifier's, raised to whatever the
    /// durable store already holds beyond them (M6-C276).
    version_fences: MembershipVersionState,
    /// The monotonic deadline of every active admission.
    active_peer_deadlines: Vec<Instant>,
    own_key_missing_passes: u32,
    node_omitted_passes: u32,
    below_minimum_since: Option<Instant>,
    below_minimum_persisted: Duration,
    prolonged_unready: Duration,
    last_counted_unready_pass: Option<Instant>,
    surrender_bounds: SurrenderBounds,
}

/// A published state as it reads at one instant, with trust expiry applied.
struct ExpiryView {
    readiness: MembershipReadiness,
    active_peer_count: usize,
    /// Whether the owning task still has to apply what this read saw.
    owner_must_expire: bool,
}

impl PublishedState {
    /// The membership and signed-route parts of PeerRuntime::reports_ready.
    /// A renewed record with the same usable evidence leaves time intact.
    fn permits_settling(
        &self,
        readiness: &PeerReadiness,
        local: &str,
        now: DateTime<Utc>,
        monotonic_now: Instant,
        change: &mut Option<DateTime<Utc>>,
    ) -> bool {
        if self.readiness != MembershipReadiness::Ready
            || trust_window_expired(self.evidence, &self.verifier, now, monotonic_now)
        {
            return false;
        }
        let mut targets = route_targets_observing(&self.verifier, now, |membership| {
            if membership.node_id() == local {
                return;
            }
            // PeerRouteTarget uses early activation with skew and strict
            // expiry. Remember only the next possible change to the set.
            let record = membership.record();
            let keys = membership
                .keys()
                .iter()
                .filter(|key| !key.revoked)
                .map(|key| (key.not_before, key.expires_at));
            for (from, until) in std::iter::once((record.not_before, record.expires_at)).chain(keys)
            {
                let start = from.checked_sub_signed(membership.activation_skew());
                for at in [start, Some(until)].into_iter().flatten() {
                    if at > now && change.is_none_or(|next| at < next) {
                        *change = Some(at);
                    }
                }
            }
        });
        if targets.is_empty() {
            // Even a single-relay directory must supply its own key.
            return false;
        }
        targets.retain(|target| target.node_id() != local);
        readiness.is_ready_for(&targets)
    }

    /// Read this state at `now`, exactly as the owning task's expiry sweep
    /// would leave it: a passed trust window reads as
    /// [`readiness_after_trust_expiry`] gives (`CheckpointExpired`, unless a
    /// later pass concluded something about this relay's own record) with no
    /// admission, and an admission past its own deadline is not counted.
    /// The read never waits for the owning task.
    fn view_at(&self, now: DateTime<Utc>, monotonic_now: Instant) -> ExpiryView {
        if trust_window_expired(self.evidence, &self.verifier, now, monotonic_now) {
            let readiness = readiness_after_trust_expiry(&self.readiness);
            return ExpiryView {
                owner_must_expire: self.readiness != readiness
                    || !self.active_peer_deadlines.is_empty(),
                readiness,
                active_peer_count: 0,
            };
        }
        let live = self
            .active_peer_deadlines
            .iter()
            .filter(|deadline| **deadline > monotonic_now)
            .count();
        ExpiryView {
            readiness: self.readiness.clone(),
            active_peer_count: live,
            owner_must_expire: live != self.active_peer_deadlines.len(),
        }
    }
}

/// Whether the trust window of the last `Ready` pass has ended at this
/// instant.  Before the first `Ready` pass there is no window to expire.
/// The owning task's sweep and every reader use this one predicate.
fn trust_window_expired(
    evidence: VerifiedEvidence,
    verifier: &MembershipVerifier,
    now: DateTime<Utc>,
    monotonic_now: Instant,
) -> bool {
    evidence.trust().is_some_and(|trust| {
        monotonic_now >= trust.deadline
            || now >= trust.expires_at
            || verifier.fresh_checkpoint(now).is_err()
    })
}

/// The readiness a passed trust window leaves behind.
///
/// The window belongs to the last `Ready` pass.  `MissingLocalKey` and
/// `MissingLocalMembership` are installed only by a later pass that verified
/// a fresh checkpoint and every record and then concluded something about
/// this relay's own record; that pass already withdrew every admission.  The
/// older window lapsing afterwards says nothing newer, so it must not replace
/// that conclusion with `CheckpointExpired`: the ownership surrender
/// (M7-C181, M7-C182) and the staged-key switch (M8-C65) are read from it and
/// would otherwise flap until the next pass re-installed it (M6-C276).  The
/// kept reasons are unready and admit nothing, and the approval read still
/// checks the retained checkpoint, record and key windows against the clock.
///
/// Every other readiness becomes `CheckpointExpired`, as before: `Ready`,
/// and the reasons a pass installs without fresh verified evidence of this
/// relay's own record, some of which leave admissions standing.
fn readiness_after_trust_expiry(current: &MembershipReadiness) -> MembershipReadiness {
    let reason = match current {
        MembershipReadiness::Unready(
            reason @ (MembershipUnreadyReason::MissingLocalKey
            | MembershipUnreadyReason::MissingLocalMembership),
        ) => *reason,
        MembershipReadiness::Starting
        | MembershipReadiness::Ready
        | MembershipReadiness::Unready(
            MembershipUnreadyReason::UnknownAuthority
            | MembershipUnreadyReason::CheckpointExpired
            | MembershipUnreadyReason::CatalogUnavailable
            | MembershipUnreadyReason::MembershipRejected
            | MembershipUnreadyReason::PersistenceUnavailable
            | MembershipUnreadyReason::Cancelled,
        ) => MembershipUnreadyReason::CheckpointExpired,
    };
    MembershipReadiness::Unready(reason)
}

/// The verifier's version fences, each raised to the durable store's where
/// the store holds a higher one.  Never lower than either.
fn fences_in_force(
    mut fences: MembershipVersionState,
    persisted: Option<&MembershipVersionState>,
) -> MembershipVersionState {
    let Some(persisted) = persisted else {
        return fences;
    };
    fences.checkpoint_version = fences.checkpoint_version.max(persisted.checkpoint_version);
    for (node_id, version) in &persisted.node_versions {
        let fence = fences
            .node_versions
            .entry(node_id.clone())
            .or_insert(*version);
        *fence = (*fence).max(*version);
    }
    fences
}

/// The transport's identity installation, type-erased for the owner's
/// command queue.  It answers whether the installation succeeded and hands
/// its typed outcome back to the caller itself.
type InstallIdentity = Box<dyn FnOnce() -> bool + Send>;

/// The owner's answer to an identity switch.
enum SwitchAnswer {
    NotApproved(LocalKeyApproval),
    InstallFailed,
    Installed,
}

type PassResult = Result<MembershipSnapshot, MembershipRuntimeError>;

/// Only a cold startup retry has an overall deadline. Its expiry ends that
/// wait, without cancelling the runtime or discarding a writer's fences.
enum ReconcileAnswer {
    Complete(PassResult),
    EqualVersionRefusal {
        error: MembershipError,
        refused_at: tokio::time::Instant,
    },
    ColdTimeout,
}

impl ReconcileAnswer {
    fn into_result(self) -> PassResult {
        match self {
            Self::Complete(result) => result,
            Self::EqualVersionRefusal { error, .. } => {
                Err(MembershipRuntimeError::Membership(error))
            }
            Self::ColdTimeout => Err(MembershipRuntimeError::NotReady),
        }
    }
}

struct ReconcileRequest {
    until: Option<tokio::time::Instant>,
    reply: oneshot::Sender<ReconcileAnswer>,
}

/// One request to the membership owner task.
enum Command {
    Reconcile(ReconcileRequest),
    SwitchLocalServingSpki {
        spki: String,
        install: InstallIdentity,
        reply: oneshot::Sender<SwitchAnswer>,
    },
    AdmitPeer {
        identity: PeerIdentity,
        reply: oneshot::Sender<Result<PeerAdmission, MembershipRuntimeError>>,
    },
    RemovePeer {
        identity: PeerIdentity,
        reply: oneshot::Sender<()>,
    },
    SetInvalidationCallback {
        callback: Option<PeerInvalidationCallback>,
        reply: oneshot::Sender<()>,
    },
    RestoreVersionState {
        version_state: MembershipVersionState,
        reply: oneshot::Sender<Result<(), MembershipRuntimeError>>,
    },
    SetSurrenderBounds {
        bounds: SurrenderBounds,
        reply: oneshot::Sender<()>,
    },
    Cancel {
        reply: oneshot::Sender<()>,
    },
}

/// A command that must not overlap a reconciliation pass, held until the
/// pass in flight completes.
enum GatedCommand {
    Reconcile(ReconcileRequest),
    SwitchLocalServingSpki {
        spki: String,
        install: InstallIdentity,
        reply: oneshot::Sender<SwitchAnswer>,
    },
    /// A pass in flight verifies against a copy of the verifier and installs
    /// that copy when it concludes.  A restore applied meanwhile would be
    /// overwritten by it, lowering the fence, so it waits for the pass.
    RestoreVersionState {
        version_state: MembershipVersionState,
        reply: oneshot::Sender<Result<(), MembershipRuntimeError>>,
    },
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

impl fmt::Debug for MembershipRuntime {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MembershipRuntime")
            .field("node_id", &self.shared.config.node_id)
            .field("boot_id", &"<redacted>")
            .field("started", &self.started.load(Ordering::Acquire))
            .finish_non_exhaustive()
    }
}

impl MembershipRuntime {
    /// Construct a runtime using the authoritative bounded catalog directory.
    /// Catalog implementations retain a compatibility fallback for the
    /// legacy single-record namespace, but production Redis reads all nodes.
    pub fn new(
        catalog: SharedCatalog,
        authority: Arc<dyn CheckpointAuthority>,
        config: MembershipRuntimeConfig,
        trusted_publishers: impl IntoIterator<Item = TrustedPublisherKey>,
    ) -> Result<Arc<Self>, MembershipRuntimeError> {
        Self::with_source(
            Arc::new(CatalogMembershipSource::new(catalog)),
            authority,
            config,
            trusted_publishers,
        )
    }

    /// Construct a runtime with the required durable high-water fence.
    ///
    /// The store is opened by the caller in a bounded blocking context.  This
    /// constructor performs the already-open store read and restores only its
    /// version fences before any checkpoint or catalog operation is allowed.
    pub fn new_with_store(
        catalog: SharedCatalog,
        authority: Arc<dyn CheckpointAuthority>,
        config: MembershipRuntimeConfig,
        trusted_publishers: impl IntoIterator<Item = TrustedPublisherKey>,
        store: Arc<MembershipVersionStateStore>,
    ) -> Result<Arc<Self>, MembershipRuntimeError> {
        Self::with_source_and_store(
            Arc::new(CatalogMembershipSource::new(catalog)),
            authority,
            config,
            trusted_publishers,
            store,
        )
    }

    /// Construct a runtime around an injected bounded membership source.
    pub fn with_source(
        catalog: Arc<dyn MembershipRecordSource>,
        authority: Arc<dyn CheckpointAuthority>,
        config: MembershipRuntimeConfig,
        trusted_publishers: impl IntoIterator<Item = TrustedPublisherKey>,
    ) -> Result<Arc<Self>, MembershipRuntimeError> {
        Self::with_source_and_optional_store(catalog, authority, config, trusted_publishers, None)
    }

    /// Construct a runtime around an injected source and an already-open,
    /// identity-bound durable version store.
    pub fn with_source_and_store(
        catalog: Arc<dyn MembershipRecordSource>,
        authority: Arc<dyn CheckpointAuthority>,
        config: MembershipRuntimeConfig,
        trusted_publishers: impl IntoIterator<Item = TrustedPublisherKey>,
        store: Arc<MembershipVersionStateStore>,
    ) -> Result<Arc<Self>, MembershipRuntimeError> {
        Self::with_source_and_optional_store(
            catalog,
            authority,
            config,
            trusted_publishers,
            Some(store),
        )
    }

    fn with_source_and_optional_store(
        catalog: Arc<dyn MembershipRecordSource>,
        authority: Arc<dyn CheckpointAuthority>,
        config: MembershipRuntimeConfig,
        trusted_publishers: impl IntoIterator<Item = TrustedPublisherKey>,
        version_store: Option<Arc<MembershipVersionStateStore>>,
    ) -> Result<Arc<Self>, MembershipRuntimeError> {
        config.validate()?;
        let policy = config.verifier_policy()?;
        let mut verifier = MembershipVerifier::new(policy, trusted_publishers)
            .map_err(MembershipRuntimeError::Membership)?;
        let persisted_version_state = version_store
            .as_ref()
            .map(|store| store.load().map_err(MembershipRuntimeError::Persistence))
            .transpose()?;
        if let Some(version_state) = persisted_version_state.as_ref() {
            verifier
                .restore_version_state(version_state.clone())
                .map_err(MembershipRuntimeError::Membership)?;
        }
        if crate::relay_beacon::ROLLING_UPDATE
            && let Some(store) = version_store.as_ref()
        {
            verifier.restore_record_digests(store.load_record_digests());
        }
        // The state the owning task starts from, published before that task
        // exists: nothing can change it until the first command starts the
        // task, so the two never disagree.
        let initial = PublishedState {
            owner: MembershipOwnerState::Live,
            version_fences: verifier.version_state(),
            verifier: Arc::new(verifier),
            readiness: MembershipReadiness::Starting,
            generation: 0,
            evidence: VerifiedEvidence::Unverified,
            active_peer_deadlines: Vec::new(),
            own_key_missing_passes: 0,
            node_omitted_passes: 0,
            below_minimum_since: None,
            below_minimum_persisted: Duration::ZERO,
            prolonged_unready: Duration::ZERO,
            last_counted_unready_pass: None,
            surrender_bounds: SurrenderBounds::derive(
                config.membership_record_lifetime,
                config.max_clock_skew,
            ),
        };
        Ok(Arc::new(Self {
            shared: Arc::new(Shared {
                catalog,
                authority,
                cancellation: CancellationToken::new(),
                wake: Notify::new(),
                local_serving_spki: watch::Sender::new(config.local_spki_sha256.clone()),
                published: watch::Sender::new(Arc::new(initial)),
                settling: OnceLock::new(),
                expiry_observed: Arc::new(Notify::new()),
                persisted_at_start: persisted_version_state,
                config,
                version_store,
            }),
            owner: OwnerTask::new(),
            started: AtomicBool::new(false),
        }))
    }

    /// The latest state the owning task published.
    fn published(&self) -> Arc<PublishedState> {
        Arc::clone(&self.shared.published.borrow())
    }

    /// Send one command to the owning task, starting it on first use, and
    /// wait for its answer.  `None` means the owning task is gone.
    async fn request<R>(&self, command: impl FnOnce(oneshot::Sender<R>) -> Command) -> Option<R> {
        let shared = Arc::clone(&self.shared);
        self.owner
            .request(
                MEMBERSHIP_COMMAND_QUEUE,
                move |commands| MembershipOwner::new(&shared).run(commands),
                command,
            )
            .await
    }

    /// The SPKI digest this process's readiness is currently bound to.
    #[must_use]
    pub fn local_serving_spki(&self) -> Option<String> {
        self.shared.local_serving_spki()
    }

    /// How the current verified record for this node treats `spki` now.
    ///
    /// Reads retained verified state only; it never fetches or verifies
    /// anything and grants nothing.  It answers from the readiness the
    /// owning task last installed, as it always has: the trust-expiry sweep
    /// is driven by the readiness, snapshot and binding reads, not by this
    /// one, and the record, key and checkpoint windows are still checked
    /// against the clock here.
    #[must_use]
    pub fn local_key_approval(&self, spki: &str) -> LocalKeyApproval {
        let published = self.published();
        local_key_approval_at(
            &published.readiness,
            &published.verifier,
            &self.shared.config.node_id,
            spki,
            Utc::now(),
        )
    }

    /// Bind readiness to `spki` and run `install` -- which makes the transport
    /// present that identity on new handshakes -- as one step.
    ///
    /// The step is one command of the owning task and is never taken while a
    /// reconciliation pass is in flight, so no pass reads the local digest
    /// half-way through; it is refused unless the current verified record
    /// approves `spki` at this instant.  `install` runs on the owning task,
    /// only after that check; if it fails, readiness stays bound to the
    /// previous digest.  Readiness is never satisfied by a *staged* key: only
    /// by the one being served (task row M8-C45).
    pub async fn switch_local_serving_spki<T, E>(
        &self,
        spki: &str,
        install: impl FnOnce() -> Result<T, E> + Send + 'static,
    ) -> Result<T, LocalServingSwitchError<E>>
    where
        T: Send + 'static,
        E: Send + 'static,
    {
        if !is_spki_digest(spki) {
            return Err(LocalServingSwitchError::InvalidDigest);
        }
        let (outcome, mut installed) = oneshot::channel();
        let install: InstallIdentity = Box::new(move || {
            let result = install();
            let succeeded = result.is_ok();
            // The receiver is held by the caller across the whole request.
            let _ = outcome.send(result);
            succeeded
        });
        let answer = self
            .request(|reply| Command::SwitchLocalServingSpki {
                spki: spki.to_owned(),
                install,
                reply,
            })
            .await;
        match answer {
            Some(SwitchAnswer::NotApproved(approval)) => {
                Err(LocalServingSwitchError::NotApproved(approval))
            }
            Some(SwitchAnswer::Installed | SwitchAnswer::InstallFailed) => {
                match installed.try_recv() {
                    Ok(Ok(value)) => Ok(value),
                    Ok(Err(error)) => Err(LocalServingSwitchError::Install(error)),
                    // Unreachable: the owner answers these only after running
                    // `install`.  Fail closed rather than claim a switch.
                    Err(_) => Err(LocalServingSwitchError::NotApproved(
                        LocalKeyApproval::NotReady,
                    )),
                }
            }
            // The owning task is gone: nothing was installed or bound.
            None => Err(LocalServingSwitchError::NotApproved(
                LocalKeyApproval::NotReady,
            )),
        }
    }

    /// Install or replace the process-local invalidation callback.
    pub async fn set_invalidation_callback(&self, callback: Option<PeerInvalidationCallback>) {
        let _ = self
            .request(|reply| Command::SetInvalidationCallback { callback, reply })
            .await;
    }

    /// Trigger a best-effort immediate reconcile.  Periodic reconciliation
    /// remains enabled, so lost pub/sub notifications cannot preserve stale
    /// trust indefinitely.
    pub fn notify_membership_changed(&self) {
        self.shared.wake.notify_one();
    }

    /// Run one startup/reconciliation pass synchronously.  A caller that
    /// needs a long-lived supervisor should call [`Self::start`] afterwards.
    pub async fn bootstrap(&self) -> Result<MembershipSnapshot, MembershipRuntimeError> {
        self.reconcile_once().await
    }

    // One default publication interval plus one reconcile interval. A mixed
    // publication must keep the same verifier, including every verified advance
    // from an unready pass. No supervisor or admission runs during this wait.
    async fn bootstrap_for_start(&self) -> (ReconcileAnswer, u32) {
        let mut result = self.reconcile_until(None).await;
        let mut missing_digest_passes = 0;
        if crate::relay_beacon::ROLLING_UPDATE {
            let mut first_deadline = None;
            while let ReconcileAnswer::EqualVersionRefusal { error, refused_at } = &result
                && self.shared.cold_conflict(&self.published().verifier, error)
            {
                // Time spent waiting for start() to be polled counts too.
                // Another refusal cannot extend the first one's budget.
                let deadline =
                    *first_deadline.get_or_insert_with(|| *refused_at + Duration::from_secs(25));
                missing_digest_passes += 1;
                let next = tokio::time::Instant::now() + Duration::from_secs(2);
                if next >= deadline {
                    return (ReconcileAnswer::ColdTimeout, missing_digest_passes);
                }
                tokio::time::sleep_until(next).await;
                if tokio::time::Instant::now() >= deadline {
                    return (ReconcileAnswer::ColdTimeout, missing_digest_passes);
                }
                result = self.reconcile_until(Some(deadline)).await;
            }
        }
        (result, missing_digest_passes)
    }

    /// Start the bounded five-second-or-faster reconciliation supervisor.
    /// Rolling builds first allow up to 25 seconds for a publication to
    /// supersede a restored record fence with no digest (M7-C261).
    /// Initial authority/catalog failure leaves the runtime unready but does
    /// not detach the supervisor; it will retry on the configured interval.
    pub async fn start(
        self: &Arc<Self>,
    ) -> Result<MembershipRuntimeHandle, MembershipRuntimeError> {
        if self.started.swap(true, Ordering::AcqRel) {
            return Err(MembershipRuntimeError::InvalidConfiguration);
        }
        // A failed bootstrap leaves the process unready, and a process that
        // then refuses to start reports only the readiness code.  Name the
        // typed cause once, as a reconcile does (M7-C83, E1-10): it carries
        // signed-membership evidence only.
        let (result, missing_digest_passes) = self.bootstrap_for_start().await;
        let mut bootstrap_failure = None;
        if let ReconcileAnswer::ColdTimeout = result {
            let cause = "missing_digest_timeout";
            bootstrap_failure = Some(BootstrapFailure {
                reason: MembershipUnreadyReason::MembershipRejected,
                cause,
            });
            tracing::warn!(cause, missing_digest_passes, "membership bootstrap failed");
        } else if let Err(error) = result.into_result() {
            if crate::relay_beacon::ROLLING_UPDATE {
                // Capture the refusal before spawning the supervisor. Even
                // an independent reconcile that overtook this error cannot
                // turn a failed bootstrap into a ready decision.
                let reason = match self.readiness() {
                    MembershipReadiness::Unready(reason) => reason,
                    MembershipReadiness::Starting | MembershipReadiness::Ready => {
                        MembershipUnreadyReason::MembershipRejected
                    }
                };
                // Never print the envelope, endpoint or local credentials.
                let cause = match &error {
                    MembershipRuntimeError::Membership(MembershipError::EqualVersionConflict {
                        ..
                    }) => "equal_version_conflict",
                    MembershipRuntimeError::Membership(MembershipError::VersionRollback {
                        ..
                    }) => "version_rollback",
                    MembershipRuntimeError::Membership(
                        MembershipError::CheckpointEqualVersionConflict { .. }
                        | MembershipError::CheckpointVersionRollback { .. },
                    ) => "checkpoint_conflict",
                    MembershipRuntimeError::Membership(
                        MembershipError::SignatureInvalid
                        | MembershipError::InvalidSignatureEncoding,
                    ) => "invalid_signature",
                    MembershipRuntimeError::Source(
                        MembershipSourceError::InvalidRecordEnvelope,
                    ) => "invalid_envelope",
                    _ => reason.code(),
                };
                bootstrap_failure = Some(BootstrapFailure { reason, cause });
                tracing::warn!(cause, missing_digest_passes, "membership bootstrap failed");
            } else {
                tracing::warn!(
                    ?error,
                    "membership bootstrap failed; the relay is unready until a later pass succeeds"
                );
            }
        }
        let runtime = Arc::clone(self);
        let cancellation = self.shared.cancellation.clone();
        let task = tokio::spawn(async move { runtime.run_loop().await });
        Ok(MembershipRuntimeHandle {
            cancellation,
            task,
            missing_digest_passes,
            bootstrap_failure,
        })
    }

    /// Run the supervisor until the runtime cancellation token is set.
    async fn run_loop(self: Arc<Self>) -> Result<(), MembershipRuntimeError> {
        let mut interval = tokio::time::interval(self.shared.config.membership_reconcile);
        interval.tick().await;
        loop {
            tokio::select! {
                _ = self.shared.cancellation.cancelled() => {
                    let _ = self.request(|reply| Command::Cancel { reply }).await;
                    return Ok(());
                }
                _ = interval.tick() => {
                    Self::observe_reconcile(self.reconcile_once().await);
                }
                _ = self.shared.wake.notified() => {
                    Self::observe_reconcile(self.reconcile_once().await);
                }
            }
        }
    }

    /// Name a failed periodic reconcile once, at warning level.
    ///
    /// A reconcile that fails takes this runtime out of `Ready` and
    /// invalidates every peer admission, which withdraws the transport pin
    /// set with it. Discarding the result left that transition with no
    /// operator-visible cause at all, so a peer path that failed closed for a
    /// few seconds could not be attributed (M7-C83). The typed error names
    /// signed-membership evidence only: no consumer request, body or
    /// credential passes through it.
    fn observe_reconcile(result: Result<MembershipSnapshot, MembershipRuntimeError>) {
        if let Err(error) = result {
            tracing::warn!(
                ?error,
                "membership reconcile failed; peer admissions and pins fail closed until it recovers"
            );
        }
    }

    /// A synchronous reader can see the trust deadline while an owner is
    /// preparing a fresh publication. The eventual notification can then
    /// find only renewed evidence. Expiry of an individual peer admission
    /// alone keeps the relay ready.
    fn observed_view(
        &self,
        published: &PublishedState,
        now: DateTime<Utc>,
        monotonic_now: Instant,
    ) -> ExpiryView {
        let view = published.view_at(now, monotonic_now);
        if published.readiness == MembershipReadiness::Ready
            && view.readiness != MembershipReadiness::Ready
        {
            self.interrupt_settling();
        }
        view
    }

    /// Read the published state at this instant with trust expiry applied,
    /// and tell the owning task if it still has that expiry to apply.
    ///
    /// The answer never waits for the owning task: a state past its deadline
    /// reads as expired here whether or not the owner has run.  The owner
    /// then makes the same transition in its own state and dispatches the
    /// invalidations.
    fn expiry_view(
        &self,
        published: &PublishedState,
        now: DateTime<Utc>,
        monotonic_now: Instant,
    ) -> ExpiryView {
        let view = self.observed_view(published, now, monotonic_now);
        if view.owner_must_expire {
            self.shared.expiry_observed.notify_one();
        }
        view
    }

    /// Readiness and status are calculated from retained signed evidence.  A
    /// monotonic expiry check runs on every read, even when no task has
    /// applied the expiry yet.
    #[must_use]
    pub fn snapshot(&self) -> MembershipSnapshot {
        let published = self.published();
        let view = self.expiry_view(&published, Utc::now(), Instant::now());
        membership_snapshot(
            &published.verifier,
            view.readiness,
            published.generation,
            published.evidence,
            view.active_peer_count,
        )
    }

    /// One node of [`Self::snapshot`], without copying the others.
    #[must_use]
    pub(crate) fn membership_snapshot_of(
        &self,
        node_id: &str,
    ) -> Option<RedactedMembershipSnapshot> {
        let published = self.published();
        // As for a whole snapshot: tell the owner of an expiry seen here.
        let _ = self.expiry_view(&published, Utc::now(), Instant::now());
        let membership = published.verifier.retained_membership(node_id)?;
        redacted_membership(&published.verifier, membership.clone())
    }

    /// Whether the task that owns this runtime's state is still able to
    /// change it.  `Stopped` and `Failed` are latched: the runtime then reads
    /// `Unready(Cancelled)`, holds no admission, and answers every later
    /// admit, reconcile and identity switch `Cancelled`.
    #[must_use]
    pub fn owner_state(&self) -> MembershipOwnerState {
        self.published().owner
    }

    #[must_use]
    pub fn readiness(&self) -> MembershipReadiness {
        let published = self.published();
        self.expiry_view(&published, Utc::now(), Instant::now())
            .readiness
    }

    /// Observe membership interruptions without changing admissions or
    /// keeping the peer listener alive. Installed once before startup.
    pub(crate) fn track_settling(&self, readiness: &Arc<PeerReadiness>) {
        let _ = self.shared.settling.set(Arc::downgrade(readiness));
    }

    /// A failed pin publication also prevents serving, even if no
    /// membership admission was invalidated.
    pub(crate) fn interrupt_settling(&self) {
        if let Some(readiness) = self.shared.settling.get().and_then(Weak::upgrade) {
            readiness.interrupt_settling();
        }
    }

    /// Subscribe to this runtime's publications (task row E1-43): every
    /// installed record set, readiness change and admission change.  The
    /// peer refresh loop waits on it so a signed route set that no longer
    /// matches the installed route evidence is installed and probed at once
    /// and not at the loop's next tick.  It carries no state to the caller.
    #[must_use]
    pub fn changes(&self) -> MembershipChanges {
        MembershipChanges(self.shared.published.subscribe())
    }

    /// Return bounded peer route targets from the current verified signed
    /// directory.  The target contains only the private endpoint, TLS name,
    /// and currently valid public SPKI pins needed for an authenticated
    /// readiness probe; it is never included in the public health snapshot.
    ///
    /// A signed membership record does not carry a boot ID.  The probe uses
    /// the authenticated certificate's node/SPKI identity, while owner
    /// routing continues to bind the catalog-selected boot ID before any
    /// request body is admitted.
    #[must_use]
    pub fn verified_peer_route_targets(&self) -> Vec<PeerRouteTarget> {
        let now = Utc::now();
        let published = self.published();
        // A trust window that has passed leaves nothing routable, whether or
        // not the owning task has applied the expiry yet.
        let view = self.observed_view(&published, now, Instant::now());
        if !matches!(view.readiness, MembershipReadiness::Ready) {
            return Vec::new();
        }
        route_targets_at(&published.verifier, now)
    }

    /// Return the process's fresh node/boot/SPKI tuple when the caller has
    /// supplied the observed local peer certificate pin.  This tuple is useful
    /// to the peer transport policy and does not itself grant admission.
    #[must_use]
    pub fn local_peer_identity(&self) -> Option<PeerIdentity> {
        self.local_serving_spki().map(|spki_sha256| {
            PeerIdentity::new(
                &self.shared.config.node_id,
                &self.shared.config.boot_id,
                spki_sha256,
            )
        })
    }

    /// Return the highest accepted version fences for restricted local
    /// persistence.  Restoring these fences never accepts record bytes.
    #[must_use]
    pub fn version_state(&self) -> MembershipVersionState {
        self.published().version_fences.clone()
    }

    pub async fn restore_version_state(
        &self,
        version_state: MembershipVersionState,
    ) -> Result<(), MembershipRuntimeError> {
        self.request(|reply| Command::RestoreVersionState {
            version_state,
            reply,
        })
        .await
        .unwrap_or(Err(MembershipRuntimeError::Cancelled))
    }

    /// Admit an mTLS-authenticated peer and return a cancellation-bound,
    /// monotonic trust deadline.  The caller must still check the deadline
    /// immediately before each request/dispatch.
    pub async fn admit_peer(
        &self,
        identity: PeerIdentity,
    ) -> Result<PeerAdmission, MembershipRuntimeError> {
        self.request(|reply| Command::AdmitPeer { identity, reply })
            .await
            // The owning task is gone, so nothing can be admitted.
            .unwrap_or(Err(MembershipRuntimeError::Cancelled))
    }

    /// Remove an active peer after its transport has closed.
    pub async fn remove_peer(&self, identity: &PeerIdentity) {
        let identity = identity.clone();
        let _ = self
            .request(|reply| Command::RemovePeer { identity, reply })
            .await;
    }

    /// Match a peer identity against current verifier state without retaining
    /// an active connection token.  Transport policy adapters can use this for
    /// route selection before opening a stream.
    pub fn verified_peer_binding(
        &self,
        identity: &PeerIdentity,
    ) -> Result<VerifiedPeerBinding, MembershipRuntimeError> {
        let now_wall = Utc::now();
        let published = self.published();
        let view = self.expiry_view(&published, now_wall, Instant::now());
        if !matches!(view.readiness, MembershipReadiness::Ready) {
            return Err(MembershipRuntimeError::NotReady);
        }
        published
            .verifier
            .bind_peer(
                &identity.node_id,
                &identity.boot_id,
                &identity.spki_sha256,
                now_wall,
            )
            .map_err(|_| MembershipRuntimeError::PeerRejected)
    }

    /// Perform one full nonce/checkpoint/catalog reconciliation pass.
    ///
    /// Pub/sub wakeups, the periodic timer, and an operator-triggered
    /// bootstrap may all race.  The owning task keeps one complete pass in
    /// flight and starts the next request only when it has concluded, so a
    /// slower persistence result cannot be overtaken by a later pass.
    pub async fn reconcile_once(&self) -> Result<MembershipSnapshot, MembershipRuntimeError> {
        self.reconcile_until(None).await.into_result()
    }

    async fn reconcile_until(&self, until: Option<tokio::time::Instant>) -> ReconcileAnswer {
        self.request(|reply| Command::Reconcile(ReconcileRequest { until, reply }))
            .await
            .unwrap_or(ReconcileAnswer::Complete(Err(
                MembershipRuntimeError::Cancelled,
            )))
    }

    /// Why this relay must surrender the device ownership it holds now, if
    /// it must (M7-C181, M7-C182, M7-C184). Reads retained in-process state
    /// only; it never fetches anything.
    ///
    /// The more specific causes are checked first. Deliberately narrower
    /// than "not ready": a single failed pass, an unreachable catalog, or
    /// clock-offset health (which is not membership state at all) never
    /// answers `Some` here.
    #[must_use]
    pub fn ownership_surrender_cause(&self) -> Option<OwnershipSurrenderCause> {
        let state = self.published();
        let MembershipReadiness::Unready(reason) = state.readiness else {
            return None;
        };
        let bounds = state.surrender_bounds;
        match reason {
            MembershipUnreadyReason::MissingLocalKey
                if state.own_key_missing_passes >= OWN_KEY_SURRENDER_CONFIRMATIONS =>
            {
                Some(OwnershipSurrenderCause::OwnKeyRetired)
            }
            MembershipUnreadyReason::MissingLocalMembership
                if state.node_omitted_passes >= OWN_KEY_SURRENDER_CONFIRMATIONS =>
            {
                Some(OwnershipSurrenderCause::NodeRemoved)
            }
            MembershipUnreadyReason::MissingLocalMembership
                if state.below_minimum_since.is_some()
                    && state.below_minimum_persisted >= bounds.local_record_below_minimum =>
            {
                Some(OwnershipSurrenderCause::LocalRecordBelowMinimum)
            }
            // Only while the latest pass itself counted: a relay whose
            // catalog is unreachable now, or that is inside a shared outage
            // now, keeps what it accrued but does not surrender on it.
            _ if state.last_counted_unready_pass.is_some()
                && state.prolonged_unready >= bounds.prolonged_unready =>
            {
                Some(OwnershipSurrenderCause::ProlongedUnready)
            }
            _ => None,
        }
    }

    /// The time-based surrender bounds in effect.
    #[must_use]
    pub fn surrender_bounds(&self) -> SurrenderBounds {
        self.published().surrender_bounds
    }

    /// Replace the time-based surrender bounds. A test seam: the relay
    /// itself always runs with [`SurrenderBounds::derive`].
    #[doc(hidden)]
    pub async fn set_surrender_bounds(&self, bounds: SurrenderBounds) {
        let _ = self
            .request(|reply| Command::SetSurrenderBounds { bounds, reply })
            .await;
    }

    /// Consecutive completed reconcile passes that concluded this relay's
    /// served key is not approved by its own verified record.
    #[must_use]
    pub fn own_key_missing_passes(&self) -> u32 {
        self.published().own_key_missing_passes
    }

    /// Whether this relay must surrender the device ownership it holds
    /// because its own served key is missing or revoked in its own verified
    /// membership record, confirmed by [`OWN_KEY_SURRENDER_CONFIRMATIONS`]
    /// consecutive reconcile passes (task row M7-C181).
    ///
    /// Deliberately narrower than "not ready": a checkpoint authority or
    /// catalog read failure, a rejected record, an expired checkpoint or key
    /// window, or clock-offset health never answers `true` here. Those only
    /// withdraw readiness and admission (M7-C86, M7-C90, M7-C91); the owner
    /// lease rules still bound what an unready owner may dispatch.
    #[must_use]
    pub fn own_key_surrender_required(&self) -> bool {
        self.ownership_surrender_cause() == Some(OwnershipSurrenderCause::OwnKeyRetired)
    }
}

fn local_key_approval_at(
    readiness: &MembershipReadiness,
    verifier: &MembershipVerifier,
    node_id: &str,
    spki: &str,
    now: DateTime<Utc>,
) -> LocalKeyApproval {
    // `MissingLocalKey` is the one unready state whose retained evidence
    // is fully verified and current: the pass verified a fresh checkpoint
    // and every record, and concluded only that the *served* key is not
    // approved by this node's record. Answering from that evidence lets
    // a staged successor the same record approves be switched to, which
    // is the only way out of that state during a rotation whose
    // predecessor was withdrawn early (M8-C65). Every other unready
    // reason means the evidence itself is missing, failed or expired.
    if !matches!(
        readiness,
        MembershipReadiness::Ready
            | MembershipReadiness::Unready(MembershipUnreadyReason::MissingLocalKey)
    ) {
        return LocalKeyApproval::NotReady;
    }
    let Ok(checkpoint) = verifier.fresh_checkpoint(now) else {
        return LocalKeyApproval::NotReady;
    };
    let Some(minimum) = checkpoint
        .checkpoint()
        .minimum_versions
        .get(node_id)
        .copied()
    else {
        return LocalKeyApproval::Absent;
    };
    let Some(membership) = verifier
        .retained_membership(node_id)
        .filter(|membership| membership.record().record_version >= minimum)
    else {
        return LocalKeyApproval::Absent;
    };
    let mut listed = LocalKeyApproval::Absent;
    for key in membership
        .keys()
        .iter()
        .filter(|key| key.spki_sha256 == spki)
    {
        if key.revoked {
            return LocalKeyApproval::Revoked;
        }
        // M7-C171, option (a): activation within the skew, expiry strict.
        if membership.key_window_open(key, now) && membership.record().expires_at >= now {
            return LocalKeyApproval::Approved {
                record_version: membership.record().record_version,
            };
        }
        listed = LocalKeyApproval::OutsideWindow;
    }
    listed
}

/// A subscription to a [`MembershipRuntime`]'s publications; see
/// [`MembershipRuntime::changes`].
pub struct MembershipChanges(watch::Receiver<Arc<PublishedState>>);

impl MembershipChanges {
    /// Wait for the next publication.  `false` when the runtime is gone and
    /// nothing will be published again.
    pub async fn changed(&mut self) -> bool {
        self.0.changed().await.is_ok()
    }
}

fn route_targets_at(verifier: &MembershipVerifier, now: DateTime<Utc>) -> Vec<PeerRouteTarget> {
    route_targets_observing(verifier, now, |_| {})
}

fn route_targets_observing(
    verifier: &MembershipVerifier,
    now: DateTime<Utc>,
    observe: impl FnMut(&VerifiedMembership),
) -> Vec<PeerRouteTarget> {
    let Ok(checkpoint) = verifier.fresh_checkpoint(now) else {
        return Vec::new();
    };
    let minimum_versions = checkpoint.checkpoint().minimum_versions.clone();
    verifier
        .retained_memberships()
        .into_iter()
        .filter(|membership| {
            minimum_versions
                .get(membership.node_id())
                .is_some_and(|minimum| membership.record().record_version >= *minimum)
        })
        .inspect(observe)
        .filter_map(|membership| PeerRouteTarget::from_verified_membership(&membership, now))
        .take(MAX_MEMBERSHIP_RECORDS)
        .collect()
}

/// What the checkpoint fetch of one reconciliation pass produced.
struct FetchedCheckpoint {
    nonce: String,
    request_started_wall: DateTime<Utc>,
    request_started_mono: Instant,
    response: CheckpointResponse,
    checkpoint_received_wall: DateTime<Utc>,
}

/// A candidate that verified a checkpoint and concluded unready.
struct UnreadyInstall {
    verifier: MembershipVerifier,
    reason: MembershipUnreadyReason,
    checkpoint: VerifiedCheckpoint,
    invalidation_reason: PeerInvalidationReason,
}

/// A candidate that concluded `Ready`.
struct ReadyInstall {
    verifier: MembershipVerifier,
    checkpoint: VerifiedCheckpoint,
    trust: TrustWindow,
    records_received_wall: DateTime<Utc>,
    records_received_mono: Instant,
}

/// How one reconciliation pass concluded.  The pass itself changes no
/// membership state: the owning task installs its conclusion in one step.
enum PassConclusion {
    /// A cold retry ran out of time waiting for the authority or catalog.
    ColdTimeout,
    /// The pass failed before it had a candidate to install.
    Failed(MembershipRuntimeError),
    /// The candidate is installed as unready and the pass reports `error`.
    Unready(Box<UnreadyInstall>, MembershipRuntimeError),
    /// The candidate is installed as `Ready`.
    Ready(Box<ReadyInstall>),
}

/// What a pass observed and persisted besides its conclusion.
struct PassNotes {
    /// The version fences last written to the durable store.  Only passes
    /// write the store, and at most one pass is in flight.
    last_persisted: Option<MembershipVersionState>,
    /// The local-membership gap this pass concluded, if any (M7-C182).
    local_gap: Option<LocalMembershipGap>,
    /// Whether this pass saw the signature of a shared publisher outage: a
    /// fresh checkpoint, but no record for any node it names still inside
    /// its signed lifetime (M7-C186).
    publisher_outage: bool,
}

struct PassOutput {
    conclusion: PassConclusion,
    notes: PassNotes,
}

/// Only read-only work may be dropped at the cold-start deadline. The owner
/// always joins persistence, even when it must refuse the resulting candidate.
async fn bounded_read<T>(
    until: Option<tokio::time::Instant>,
    read: impl Future<Output = T>,
) -> Option<T> {
    match until {
        None => Some(read.await),
        Some(deadline) if tokio::time::Instant::now() >= deadline => None,
        Some(deadline) => tokio::time::timeout_at(deadline, read).await.ok(),
    }
}

impl Shared {
    fn local_serving_spki(&self) -> Option<String> {
        self.local_serving_spki.borrow().clone()
    }

    /// The first stage of a pass: obtain a fresh nonce-bound checkpoint.  It
    /// reads no membership state.
    async fn fetch_stage(self: Arc<Self>) -> FetchStageOutput {
        let fetched = self.fetch().await;
        (self, fetched)
    }

    async fn fetch(&self) -> Result<FetchedCheckpoint, MembershipRuntimeError> {
        let nonce = uuid::Uuid::new_v4().simple().to_string();
        let request = CheckpointRequest {
            deployment_id: self.config.deployment_id.clone(),
            deployment_incarnation: self.config.deployment_incarnation.clone(),
            nonce: nonce.clone(),
        };
        let request_started_wall = Utc::now();
        let request_started_mono = Instant::now();
        let response = self.fetch_checkpoint(request).await?;
        let checkpoint_received_wall = Utc::now();
        Ok(FetchedCheckpoint {
            nonce,
            request_started_wall,
            request_started_mono,
            response,
            checkpoint_received_wall,
        })
    }

    /// The second stage of a pass: verify the checkpoint and the catalog
    /// records against `candidate_verifier`, a copy of the live verifier the
    /// owning task took when the checkpoint arrived, and conclude.
    ///
    /// All verification is staged against that copy. Existing verified
    /// bindings remain usable while a candidate is being persisted; only the
    /// successful, durable candidate is swapped into live state, by the
    /// owning task, when this stage returns.
    async fn verify_stage(
        self: Arc<Self>,
        fetched: FetchedCheckpoint,
        candidate_verifier: MembershipVerifier,
        last_persisted: Option<MembershipVersionState>,
        until: Option<tokio::time::Instant>,
    ) -> PassOutput {
        let mut notes = PassNotes {
            last_persisted,
            local_gap: None,
            publisher_outage: false,
        };
        let conclusion = self
            .conclude(fetched, candidate_verifier, &mut notes, until)
            .await
            .unwrap_or_else(PassConclusion::Failed);
        PassOutput { conclusion, notes }
    }

    // EqualVersionConflict also covers a different record at a *known*
    // version. Only an exact restored fence with neither bytes nor a matching
    // digest can wait, and only before this runtime has ever been ready.
    fn cold_conflict(&self, verifier: &MembershipVerifier, error: &MembershipError) -> bool {
        let MembershipError::EqualVersionConflict { node_id, version } = error else {
            return false;
        };
        crate::relay_beacon::ROLLING_UPDATE
            && self.published.borrow().generation == 0
            && self
                .persisted_at_start
                .as_ref()
                .and_then(|state| state.node_versions.get(node_id))
                == Some(version)
            && verifier.retained_membership(node_id).is_none()
            && !verifier.record_digests().records.contains_key(node_id)
    }

    async fn conclude(
        &self,
        fetched: FetchedCheckpoint,
        mut candidate_verifier: MembershipVerifier,
        notes: &mut PassNotes,
        until: Option<tokio::time::Instant>,
    ) -> Result<PassConclusion, MembershipRuntimeError> {
        let FetchedCheckpoint {
            nonce,
            request_started_wall,
            request_started_mono,
            response,
            checkpoint_received_wall,
        } = fetched;
        let checkpoint = candidate_verifier
            .verify_checkpoint(response.as_bytes(), &nonce, checkpoint_received_wall)
            .map_err(map_checkpoint_error)?;

        // A valid checkpoint advances the high-water fence even if the
        // subsequent catalog snapshot is malformed.  Persist it before the
        // untrusted record bytes are read so a restart cannot replay an
        // already accepted checkpoint.
        let checkpoint_version_state = candidate_verifier.version_state();
        self.persist_if_changed(notes, checkpoint_version_state)
            .await?;

        let Some(records) = bounded_read(until, self.read_memberships()).await else {
            return Ok(PassConclusion::ColdTimeout);
        };
        let records = records?;
        // Record and key windows are evaluated at the instant the records
        // were read, not at checkpoint receipt. A same-key re-sign published
        // between the two carries a signing instant later than checkpoint
        // receipt; the verifier accepts it (it is inside the clock-skew
        // allowance) and retains it as the node's highest version, so judging
        // its key window at the earlier instant found no active local key,
        // reported `PeerRejected`, and revoked every admission (M7-C170).
        // Nothing is widened: the read instant is the moment this relay
        // actually holds the evidence, and every check stays strict at it.
        let records_received_wall = Utc::now();
        let records_received_mono = Instant::now();
        let checkpoint_minimums = &checkpoint.checkpoint().minimum_versions;
        let skew = chrono::Duration::from_std(self.config.max_clock_skew)
            .unwrap_or(chrono::Duration::zero());
        let freshness_floor = records_received_wall - skew;
        // Whether any record for a node the checkpoint names, at or above its
        // minimum, is still inside its signed lifetime (M7-C186). Computed
        // over every record, before and independently of verification (which
        // can stop at the first failure), from each record's *claimed* node,
        // version and expiry: it only decides whether this pass counts
        // toward a surrender, never what is trusted.
        let fresh_named_record = records.iter().any(|catalog_record| {
            serde_json::from_slice::<tunnel_cluster::membership::SignedMembershipRecord>(
                &catalog_record.bytes,
            )
            .is_ok_and(|signed| {
                checkpoint_minimums
                    .get(&signed.node_id)
                    .is_some_and(|&minimum| signed.record_version >= minimum)
                    && signed.expires_at >= freshness_floor
            })
        });
        let mut cold_peer = None;
        let record_result = (|| {
            let mut cold_local = None;
            if records.len() > MAX_MEMBERSHIP_RECORDS {
                return Err(MembershipRuntimeError::Source(
                    MembershipSourceError::TooManyRecords,
                ));
            }
            let mut seen_nodes = BTreeSet::new();
            for catalog_record in records {
                if catalog_record.bytes.is_empty()
                    || catalog_record.bytes.len() > MAX_CHECKPOINT_BYTES
                    || catalog_record.version == 0
                {
                    return Err(MembershipRuntimeError::Source(
                        MembershipSourceError::InvalidRecordEnvelope,
                    ));
                }
                let signed: tunnel_cluster::membership::SignedMembershipRecord =
                    serde_json::from_slice(&catalog_record.bytes).map_err(|_| {
                        MembershipRuntimeError::Source(MembershipSourceError::InvalidRecordEnvelope)
                    })?;
                if signed.record_version != catalog_record.version
                    || !seen_nodes.insert(signed.node_id.clone())
                {
                    return Err(MembershipRuntimeError::Source(
                        MembershipSourceError::InvalidRecordEnvelope,
                    ));
                }
                // M7-C185: the catalog never deletes a removed node's record,
                // so a record the checkpoint does not ask for must not fail
                // every relay's pass. Selected by the record's claimed node
                // and version *before* verification -- the shape check runs
                // first inside `verify_membership`, so a removed record that
                // has also expired would otherwise fail as a window error.
                // A record for a node the checkpoint omits is skipped; a
                // record below its node's minimum is absent for that node
                // only (for this relay's own node that is M7-C182 case (b)).
                // Skipped records are never signature-checked. That grants
                // nothing: a skipped record is never retained, bound or
                // routed to. Everything else stays fatal: a bad signature,
                // non-canonical encoding, a rollback, an equal-version
                // conflict, and any unexpired record at or above its minimum
                // that fails any check (expired peer records: M7-C187 below).
                let Some(&minimum) = checkpoint_minimums.get(&signed.node_id) else {
                    continue;
                };
                if signed.record_version < minimum {
                    continue;
                }
                // M7-C187: another node's record past its signed lifetime
                // plus the accepted skew -- exactly the instant verification
                // would report `Expired` -- is absent for that node only, so
                // one lapsed record costs that node its route instead of
                // failing every relay's pass. Selected from the claimed
                // expiry before verification, like M7-C185, and never
                // signature-checked: it grants nothing, because routing and
                // peer binding re-check the retained record's own window
                // and an unverified record is never retained. This relay's
                // own expired record is still verified and stays fatal, and
                // every unexpired record still fails the pass on any check.
                //
                // One carve-out keeps "absent" from granting anything: a
                // lapsed record at a version above one this relay retains
                // verified and still inside its window (plus skew) is not
                // skipped. Skipping it would leave that older record
                // routable, although the publisher has superseded it -- an
                // already-expired revision is how a publisher withdraws a
                // node's live record -- so it stays fatal as before. A
                // stuck publisher never reaches this: its node's last record
                // is the one retained, and any older one lapsed first.
                if signed.node_id != self.config.node_id
                    && signed.expires_at < freshness_floor
                    && !candidate_verifier
                        .retained_membership(&signed.node_id)
                        .is_some_and(|retained| {
                            retained.record().record_version < signed.record_version
                                && retained.record().expires_at >= freshness_floor
                        })
                {
                    continue;
                }
                if let Err(error) = candidate_verifier
                    .verify_membership(&catalog_record.bytes, records_received_wall)
                {
                    if !self.cold_conflict(&candidate_verifier, &error) {
                        return Err(MembershipRuntimeError::Membership(error));
                    }
                    // Keep checking the entire publication. A later bad record
                    // must fail immediately, and a later advance must be fenced
                    // even while an earlier record remains cold.
                    if signed.node_id == self.config.node_id {
                        // A signature alone cannot approve a key. It can rule
                        // out waiting when this identity cannot serve anyway.
                        let serving = self.local_serving_spki();
                        let Some(key) = signed.keys.iter().find(|key| {
                            Some(key.spki_sha256.as_str()) == serving.as_deref()
                                && !key.revoked
                                && key.not_before <= records_received_wall + skew
                        }) else {
                            return Err(MembershipRuntimeError::PeerRejected);
                        };
                        let expires = signed
                            .expires_at
                            .min(key.expires_at)
                            .min(checkpoint.checkpoint().expires_at);
                        if expires <= records_received_wall
                            || monotonic_deadline(
                                request_started_wall,
                                request_started_mono,
                                expires,
                            ) <= records_received_mono
                        {
                            return Err(MembershipRuntimeError::CheckpointExpired);
                        }
                        cold_local = Some(error);
                    } else {
                        cold_peer.get_or_insert(error);
                    }
                }
            }
            if let Some(error) = cold_local {
                return Err(MembershipRuntimeError::Membership(error));
            }
            Ok::<_, MembershipRuntimeError>(())
        })();
        // A publisher outage signature: the checkpoint is fresh but no node
        // it names has a record still inside its lifetime (M7-C186).
        if !fresh_named_record {
            notes.publisher_outage = true;
        }
        let checkpoint_expiry = checkpoint.checkpoint().expires_at;
        let verified_checkpoint = VerifiedCheckpoint {
            version: checkpoint.checkpoint().checkpoint_version,
            expires_at: checkpoint_expiry,
            verified_at: checkpoint_received_wall,
        };
        if let Err(error) = record_result {
            // Persist partially accepted record fences before installing the
            // failed candidate as unready. This also covers a valid
            // checkpoint followed by malformed catalog input.
            let reason = if matches!(error, MembershipRuntimeError::PeerRejected) {
                MembershipUnreadyReason::MissingLocalKey
            } else {
                MembershipUnreadyReason::MembershipRejected
            };
            let version_state = candidate_verifier.version_state();
            self.persist_if_changed(notes, version_state).await?;
            return Ok(PassConclusion::Unready(
                Box::new(UnreadyInstall {
                    verifier: candidate_verifier,
                    reason,
                    checkpoint: verified_checkpoint,
                    invalidation_reason: PeerInvalidationReason::MembershipRevoked,
                }),
                error,
            ));
        }

        let Some(local_minimum_version) = checkpoint
            .checkpoint()
            .minimum_versions
            .get(&self.config.node_id)
            .copied()
        else {
            let version_state = candidate_verifier.version_state();
            self.persist_if_changed(notes, version_state).await?;
            // A fresh signed checkpoint that does not name this node, and no
            // record for it in the catalog (one would have failed
            // verification as `NodeNotInCheckpoint`): a signed removal
            // (M7-C182, case (a)).
            notes.local_gap = Some(LocalMembershipGap::NodeOmitted);
            return Ok(PassConclusion::Unready(
                Box::new(UnreadyInstall {
                    verifier: candidate_verifier,
                    reason: MembershipUnreadyReason::MissingLocalMembership,
                    checkpoint: verified_checkpoint,
                    invalidation_reason: PeerInvalidationReason::MembershipRevoked,
                }),
                MembershipRuntimeError::NotReady,
            ));
        };
        let local_membership = candidate_verifier
            .retained_membership(&self.config.node_id)
            .filter(|membership| membership.record().record_version >= local_minimum_version)
            .cloned();
        let Some(local_membership) = local_membership else {
            // Every record in the candidate verified; what is missing is a
            // usable record for *this* node at or above the checkpoint's
            // minimum version. That is `MissingLocalMembership`, the same
            // condition as a checkpoint that does not name this node, and
            // deliberately not `MembershipRejected`, which means a record
            // failed verification. (M7-C86 would retain peer pins for this
            // local condition; that retention is held, so it withdraws them
            // like every other unready reason today.)
            let version_state = candidate_verifier.version_state();
            self.persist_if_changed(notes, version_state).await?;
            // The node is named, but the catalog holds no record for it and
            // any record retained from an earlier pass is below the minimum:
            // what a publish race produces, or a publisher that stopped
            // writing this node (M7-C182, case (b)). A record that *is* in
            // the catalog below the minimum fails verification above and is
            // `MembershipRejected`, which only M7-C184 bounds.
            notes.local_gap = Some(LocalMembershipGap::BelowMinimum);
            return Ok(PassConclusion::Unready(
                Box::new(UnreadyInstall {
                    verifier: candidate_verifier,
                    reason: MembershipUnreadyReason::MissingLocalMembership,
                    checkpoint: verified_checkpoint,
                    invalidation_reason: PeerInvalidationReason::MembershipRevoked,
                }),
                MembershipRuntimeError::PeerRejected,
            ));
        };

        // Select the key for this relay's observed certificate before applying
        // the signed time window.  `active_key` intentionally returns the
        // latest valid key for peer callers, but that selection is unsafe for
        // local readiness during an overlap: an unrelated newer key must not
        // replace the identity proof for this process.  A known, non-revoked
        // local key that has expired is an expiry boundary; a missing,
        // revoked, or not-yet-active local pin remains a membership rejection.
        // The digest currently served: the owning task never switches the
        // identity while a pass is in flight, so a concurrent identity switch
        // is either wholly before or wholly after this pass.
        let local_serving_spki = self.local_serving_spki();
        let local_spki = local_serving_spki.as_deref();
        let local_key = local_spki.and_then(|spki| {
            local_membership.keys().iter().find(|key| {
                // M7-C171, option (a): a `not_before` up to the accepted
                // clock skew ahead of this relay's clock is active, as the
                // verifier already accepted the record itself; expiry stays
                // strict.
                !key.revoked
                    && key.spki_sha256 == spki
                    && local_membership.key_window_open(key, records_received_wall)
            })
        });
        let Some(local_key) = local_key else {
            let local_key_has_expired_pin = local_spki.is_some_and(|spki| {
                local_membership.keys().iter().any(|key| {
                    !key.revoked
                        && key.spki_sha256 == spki
                        && key.expires_at < records_received_wall
                })
            });
            let (reason, error, invalidation_reason) = if local_key_has_expired_pin {
                (
                    MembershipUnreadyReason::CheckpointExpired,
                    MembershipRuntimeError::CheckpointExpired,
                    PeerInvalidationReason::TrustExpired,
                )
            } else {
                // This relay's own certificate is not an approved key of its
                // own record: a statement about this relay's right to serve,
                // not about the peer keys it verified. Readiness, ownership
                // and admission still fail closed. (M7-C86 would retain the
                // peer pin set here; that retention is held, so the set is
                // withdrawn today.) The *expired* local pin above stays
                // `CheckpointExpired`.
                (
                    MembershipUnreadyReason::MissingLocalKey,
                    MembershipRuntimeError::PeerRejected,
                    PeerInvalidationReason::MembershipRevoked,
                )
            };
            let version_state = candidate_verifier.version_state();
            self.persist_if_changed(notes, version_state).await?;
            return Ok(PassConclusion::Unready(
                Box::new(UnreadyInstall {
                    verifier: candidate_verifier,
                    reason,
                    checkpoint: verified_checkpoint,
                    invalidation_reason,
                }),
                error,
            ));
        };

        let mut trust_wall_expiry = checkpoint_expiry.min(local_membership.record().expires_at);
        if local_key.expires_at < trust_wall_expiry {
            trust_wall_expiry = local_key.expires_at;
        }
        let trust_deadline = monotonic_deadline(
            request_started_wall,
            request_started_mono,
            trust_wall_expiry,
        );
        if trust_deadline <= records_received_mono || local_key.expires_at <= records_received_wall
        {
            let version_state = candidate_verifier.version_state();
            self.persist_if_changed(notes, version_state).await?;
            return Ok(PassConclusion::Unready(
                Box::new(UnreadyInstall {
                    verifier: candidate_verifier,
                    reason: MembershipUnreadyReason::CheckpointExpired,
                    checkpoint: verified_checkpoint,
                    invalidation_reason: PeerInvalidationReason::TrustExpired,
                }),
                MembershipRuntimeError::CheckpointExpired,
            ));
        }

        let version_state = candidate_verifier.version_state();

        // Verification advances the candidate fences before readiness is
        // exposed. Persist that exact high-water state first; the owning task
        // keeps answering reads and admissions from the previous verified
        // state meanwhile. Existing bindings remain usable until this durable
        // candidate is swapped.
        self.persist_if_changed(notes, version_state).await?;
        // A cold peer cannot hide a missing local record, key or expired
        // checkpoint. It still prevents both readiness and digest publication.
        if let Some(error) = cold_peer {
            return Ok(PassConclusion::Unready(
                Box::new(UnreadyInstall {
                    verifier: candidate_verifier,
                    reason: MembershipUnreadyReason::MembershipRejected,
                    checkpoint: verified_checkpoint,
                    invalidation_reason: PeerInvalidationReason::MembershipRevoked,
                }),
                MembershipRuntimeError::Membership(error),
            ));
        }
        Ok(PassConclusion::Ready(Box::new(ReadyInstall {
            verifier: candidate_verifier,
            checkpoint: verified_checkpoint,
            trust: TrustWindow {
                expires_at: trust_wall_expiry,
                deadline: trust_deadline,
            },
            records_received_wall,
            records_received_mono,
        })))
    }

    async fn fetch_checkpoint(
        &self,
        request: CheckpointRequest,
    ) -> Result<CheckpointResponse, MembershipRuntimeError> {
        request
            .validate()
            .map_err(MembershipRuntimeError::Authority)?;
        tokio::select! {
            _ = self.cancellation.cancelled() => Err(MembershipRuntimeError::Cancelled),
            response = tokio::time::timeout(
                self.config.checkpoint_timeout,
                self.authority.fetch_checkpoint(request),
            ) => match response {
                Ok(Ok(response)) => Ok(response),
                Ok(Err(error)) => Err(MembershipRuntimeError::Authority(error)),
                Err(_) => Err(MembershipRuntimeError::Authority(
                    CheckpointAuthorityError::DeadlineExceeded,
                )),
            },
        }
    }

    async fn read_memberships(
        &self,
    ) -> Result<Vec<CatalogMembershipRecord>, MembershipRuntimeError> {
        tokio::select! {
            _ = self.cancellation.cancelled() => Err(MembershipRuntimeError::Cancelled),
            records = tokio::time::timeout(
                self.config.checkpoint_timeout,
                self.catalog.read_signed_memberships(),
            ) => match records {
                Ok(Ok(records)) => Ok(records),
                Ok(Err(error)) => Err(MembershipRuntimeError::Source(error)),
                Err(_) => Err(MembershipRuntimeError::Source(MembershipSourceError::Catalog)),
            },
        }
    }

    async fn persist_version_state(
        &self,
        version_state: MembershipVersionState,
    ) -> Result<(), MembershipRuntimeError> {
        let Some(store) = self.version_store.as_ref().cloned() else {
            return Ok(());
        };
        Self::save_with_deadline(move |timing| store.save_with_timing(&version_state, timing)).await
    }

    async fn save_with_deadline(
        save: impl FnOnce(&mut SaveTiming) -> Result<(), MembershipVersionStateStoreError>
        + Send
        + 'static,
    ) -> Result<(), MembershipRuntimeError> {
        let submitted_at = Instant::now();
        let mut task = tokio::task::spawn_blocking(move || {
            let spawn_to_start_ms = elapsed_ms(submitted_at);
            let mut timing = SaveTiming::default();
            let result = save(&mut timing);
            (result, spawn_to_start_ms, timing)
        });
        match tokio::time::timeout(MAX_MEMBERSHIP_PERSISTENCE_TIMEOUT, &mut task).await {
            Ok(Ok((result, _, _))) => result.map_err(MembershipRuntimeError::Persistence),
            Ok(Err(_)) => Err(MembershipRuntimeError::Persistence(
                MembershipVersionStateStoreError::Io,
            )),
            Err(_) => {
                // Dropping a JoinHandle does not cancel a blocking task.  Join
                // it before this pass concludes so a late write can never
                // race a subsequent pass that might publish Ready.
                match task.await {
                    Ok((result, spawn_to_start_ms, timing)) => {
                        let outcome = if result.is_ok() { "ok" } else { "error" };
                        tracing::warn!(
                            phase = "membership_version_state_save",
                            outcome,
                            elapsed_ms = elapsed_ms(submitted_at),
                            spawn_to_start_ms,
                            writer_queue_ms = timing.writer_queue_ms,
                            read_ms = timing.read_ms,
                            file_write_ms = timing.file_write_ms,
                            file_sync_ms = timing.file_sync_ms,
                            rename_ms = timing.rename_ms,
                            parent_sync_ms = timing.parent_sync_ms,
                            completion_scheduling_ms = timing.completion_scheduling_ms(),
                            "membership version-state save exceeded its timeout"
                        );
                    }
                    Err(_) => tracing::warn!(
                        phase = "membership_version_state_save",
                        outcome = "join_failed",
                        elapsed_ms = elapsed_ms(submitted_at),
                        "membership version-state task failed after timeout"
                    ),
                }
                Err(MembershipRuntimeError::PersistenceTimeout)
            }
        }
    }

    /// Write `version_state` to the durable store unless it is what the store
    /// already holds.  A failure ends the pass with a persistence error,
    /// which the owning task installs as `PersistenceUnavailable` and as the
    /// invalidation of every admission when the pass returns -- there is no
    /// await between the failure and that return.
    async fn persist_if_changed(
        &self,
        notes: &mut PassNotes,
        version_state: MembershipVersionState,
    ) -> Result<(), MembershipRuntimeError> {
        if self.version_store.is_none() {
            return Ok(());
        }
        if notes.last_persisted.as_ref() == Some(&version_state) {
            return Ok(());
        }
        self.persist_version_state(version_state.clone()).await?;
        notes.last_persisted = Some(version_state);
        Ok(())
    }
}

type BoxedStage<T> = Pin<Box<dyn Future<Output = T> + Send>>;

/// The stage the pass in flight has reached.
enum PassStage {
    Fetching(BoxedStage<FetchStageOutput>),
    Verifying(BoxedStage<PassOutput>),
}

/// The fetch stage hands the shared half it holds on to the next stage, so
/// a pass in flight holds it without a gap.
type FetchStageOutput = (
    Arc<Shared>,
    Result<FetchedCheckpoint, MembershipRuntimeError>,
);

/// What a completed stage hands back to the owning task.
enum StageOutput {
    ColdTimeout,
    Fetched(
        Arc<Shared>,
        Result<FetchedCheckpoint, MembershipRuntimeError>,
    ),
    Concluded(PassOutput),
}

/// The one reconciliation pass in flight and the caller waiting for it.
struct InFlightPass {
    stage: PassStage,
    request: ReconcileRequest,
}

/// Drive the pass in flight to the end of its current stage.  Pending for
/// ever while there is none.
async fn drive_pass(pass: &mut Option<InFlightPass>) -> StageOutput {
    let Some(pass) = pass.as_mut() else {
        return std::future::pending().await;
    };
    match &mut pass.stage {
        PassStage::Fetching(stage) => {
            let Some((shared, fetched)) = bounded_read(pass.request.until, stage.as_mut()).await
            else {
                return StageOutput::ColdTimeout;
            };
            StageOutput::Fetched(shared, fetched)
        }
        PassStage::Verifying(stage) => StageOutput::Concluded(stage.as_mut().await),
    }
}

/// The task that owns the membership state.
///
/// It holds at most one reconciliation pass, as a child future it polls
/// between commands, so admissions and the other state commands are answered
/// while a pass waits on the authority, the catalog or the durable store.
/// A pass changes no state until it concludes; reconcile and identity-switch
/// requests that arrive meanwhile wait, in order, for it to conclude.
///
/// The task holds the shared half weakly, so dropping the last runtime
/// handle releases the durable version store at once, as it always has,
/// rather than when this task is next polled.  Only a pass in flight holds
/// it strongly, until it concludes.
struct MembershipOwner {
    shared: Weak<Shared>,
    expiry_observed: Arc<Notify>,
    state: RuntimeState,
    pass: Option<InFlightPass>,
    gated: VecDeque<GatedCommand>,
    /// Set by `Cancel` and never cleared.  A pass that concludes afterwards
    /// installs `Cancelled`, whatever it concluded, and no later pass starts.
    cancelled: bool,
    /// What every publication says of this task; leaves `Live` only in
    /// `Drop`.
    liveness: MembershipOwnerState,
}

impl MembershipOwner {
    fn new(shared: &Arc<Shared>) -> Self {
        let initial = Arc::clone(&shared.published.borrow());
        let state = RuntimeState {
            verifier: Arc::clone(&initial.verifier),
            readiness: initial.readiness.clone(),
            generation: initial.generation,
            evidence: initial.evidence,
            active_peers: BTreeMap::new(),
            callback: None,
            last_persisted_version_state: shared.persisted_at_start.clone(),
            own_key_missing_passes: initial.own_key_missing_passes,
            node_omitted_passes: initial.node_omitted_passes,
            below_minimum_since: initial.below_minimum_since,
            below_minimum_persisted: initial.below_minimum_persisted,
            prolonged_unready: initial.prolonged_unready,
            last_counted_unready_pass: initial.last_counted_unready_pass,
            surrender_bounds: initial.surrender_bounds,
        };
        Self {
            shared: Arc::downgrade(shared),
            expiry_observed: Arc::clone(&shared.expiry_observed),
            state,
            pass: None,
            gated: VecDeque::new(),
            cancelled: false,
            liveness: MembershipOwnerState::Live,
        }
    }

    async fn run(mut self, mut commands: mpsc::Receiver<Command>) {
        let mut open = true;
        // After the last handle is gone a pass still in flight is driven to
        // its conclusion, so a durable write it started is joined.
        while open || self.pass.is_some() {
            tokio::select! {
                command = commands.recv(), if open && self.gated.len() < MAX_GATED_COMMANDS => {
                    match command {
                        Some(command) => self.on_command(command),
                        None => open = false,
                    }
                }
                output = drive_pass(&mut self.pass), if self.pass.is_some() => {
                    self.on_stage(output);
                }
                () = self.expiry_observed.notified() => self.expire(),
            }
        }
    }

    /// Publish the state as it is now.  Every command is answered after this.
    fn publish(&self) {
        self.publish_at_boundary(|| (Utc::now(), Instant::now()));
    }

    fn publish_at_boundary(&self, mut clock: impl FnMut() -> (DateTime<Utc>, Instant)) {
        // With no runtime handle left there is no reader to publish to.
        let Some(shared) = self.shared.upgrade() else {
            return;
        };
        let next = Arc::new(self.state.published(self.liveness));
        let Some(readiness) = shared.settling.get().and_then(Weak::upgrade) else {
            shared.published.send_replace(next);
            return;
        };

        // This owner is the only publisher. Check the signed route sets
        // outside the watch lock, including an unready publication that
        // leaves all active admissions intact. Retain the old directory
        // until after the write to avoid dropping it under that lock.
        let current = Arc::clone(&shared.published.borrow());
        let mut at = Utc::now();
        let mut monotonic_at = Instant::now();
        let local = &shared.config.node_id;
        loop {
            let mut change = None;
            let continuous =
                current.permits_settling(&readiness, local, at, monotonic_at, &mut change)
                    && next.permits_settling(&readiness, local, at, monotonic_at, &mut change);
            if shared.published.send_if_modified(|published| {
                let (now, monotonic_now) = clock();
                let expired = |state: &PublishedState| {
                    trust_window_expired(state.evidence, &state.verifier, now, monotonic_now)
                };
                if !continuous || expired(published) || expired(&next) {
                    readiness.interrupt_settling();
                } else if let Some(boundary) = change
                    && boundary <= now
                {
                    // No watch update yet. Check the exact key boundary
                    // outside the lock, including tolerance and overlapping
                    // pins. Each retry advances past a distinct timestamp
                    // of the two fixed, bounded signed directories.
                    at = boundary;
                    monotonic_at = monotonic_now;
                    return false;
                }
                *published = Arc::clone(&next);
                true
            }) {
                break;
            }
        }
    }

    fn on_command(&mut self, command: Command) {
        match command {
            Command::Reconcile(request) => self.gate(GatedCommand::Reconcile(request)),
            Command::SwitchLocalServingSpki {
                spki,
                install,
                reply,
            } => self.gate(GatedCommand::SwitchLocalServingSpki {
                spki,
                install,
                reply,
            }),
            Command::AdmitPeer { identity, reply } => {
                let (result, invalidations) =
                    self.state.admit_peer(identity, Utc::now(), Instant::now());
                // A stream of a peer that is already admitted changes nothing
                // that is published.  Publishing it anyway copied every node's
                // fence and woke the peer refresh loop for each request.
                if !invalidations.is_empty() || !matches!(result, Ok((_, Admitted::Again))) {
                    self.publish();
                }
                let result = result.map(|(admission, _)| admission);
                dispatch_invalidations(invalidations);
                let _ = reply.send(result);
            }
            Command::RemovePeer { identity, reply } => {
                if let Some(peer) = self.state.active_peers.remove(&identity) {
                    peer.admission.invalidation.close();
                }
                self.publish();
                let _ = reply.send(());
            }
            Command::SetInvalidationCallback { callback, reply } => {
                self.state.callback = callback;
                let _ = reply.send(());
            }
            Command::RestoreVersionState {
                version_state,
                reply,
            } => self.gate(GatedCommand::RestoreVersionState {
                version_state,
                reply,
            }),
            Command::SetSurrenderBounds { bounds, reply } => {
                self.state.surrender_bounds = bounds;
                self.publish();
                let _ = reply.send(());
            }
            Command::Cancel { reply } => {
                self.cancelled = true;
                self.state.readiness =
                    MembershipReadiness::Unready(MembershipUnreadyReason::Cancelled);
                let invalidations = self
                    .state
                    .invalidate_active(Utc::now(), PeerInvalidationReason::RuntimeCancelled);
                self.publish();
                dispatch_invalidations(invalidations);
                let _ = reply.send(());
            }
        }
    }

    /// Apply the expiry a reader observed: the same transition the reader
    /// already answered from, made in the owned state, then its
    /// invalidations.
    fn expire(&mut self) {
        let invalidations = self.state.expire_if_needed(Utc::now(), Instant::now());
        self.publish();
        dispatch_invalidations(invalidations);
    }

    /// Run a command that must not overlap a pass now, or hold it behind the
    /// pass in flight and whatever is already waiting.
    fn gate(&mut self, command: GatedCommand) {
        if self.pass.is_some() || !self.gated.is_empty() {
            self.gated.push_back(command);
        } else {
            self.run_gated(command);
        }
    }

    fn run_gated(&mut self, command: GatedCommand) {
        match command {
            GatedCommand::RestoreVersionState {
                version_state,
                reply,
            } => {
                let result = Arc::make_mut(&mut self.state.verifier)
                    .restore_version_state(version_state)
                    .map_err(MembershipRuntimeError::Membership);
                self.publish();
                let _ = reply.send(result);
            }
            GatedCommand::Reconcile(request) if self.cancelled => {
                // Cancellation is final: no pass starts after it.
                let _ = request.reply.send(ReconcileAnswer::Complete(Err(
                    MembershipRuntimeError::Cancelled,
                )));
            }
            GatedCommand::Reconcile(request)
                if request.until.is_some() && self.state.generation != 0 =>
            {
                // An explicit reconcile completed startup while the retry
                // waited. Never run a cold pass over an admitted directory.
                let result = if self.state.readiness == MembershipReadiness::Ready {
                    Ok(self.state.snapshot())
                } else {
                    Err(MembershipRuntimeError::NotReady)
                };
                let _ = request.reply.send(ReconcileAnswer::Complete(result));
            }
            GatedCommand::Reconcile(request) => {
                // With no runtime handle left nobody waits for a pass; the
                // dropped reply reads as cancelled.
                if let Some(shared) = self.shared.upgrade() {
                    self.pass = Some(InFlightPass {
                        stage: PassStage::Fetching(Box::pin(shared.fetch_stage())),
                        request,
                    });
                }
            }
            GatedCommand::SwitchLocalServingSpki {
                spki,
                install,
                reply,
            } => {
                let _ = reply.send(self.switch_local_serving_spki(spki, install));
            }
        }
    }

    fn switch_local_serving_spki(
        &mut self,
        spki: String,
        install: InstallIdentity,
    ) -> SwitchAnswer {
        let Some(shared) = self.shared.upgrade() else {
            return SwitchAnswer::NotApproved(LocalKeyApproval::NotReady);
        };
        // Apply trust expiry before the readiness is read.  The sweep
        // otherwise runs only when a reader has observed the expiry, so a
        // `Ready` whose window had passed could still be latched here and
        // approve the switch; the approval's own checks are on the wall
        // clock alone and do not see a passed monotonic deadline (M6-C276).
        // Expiry only ever withdraws: it cannot make this check pass.
        self.expire();
        let approval = local_key_approval_at(
            &self.state.readiness,
            &self.state.verifier,
            &shared.config.node_id,
            &spki,
            Utc::now(),
        );
        if !approval.is_approved() {
            return SwitchAnswer::NotApproved(approval);
        }
        if !install() {
            return SwitchAnswer::InstallFailed;
        }
        shared.local_serving_spki.send_replace(Some(spki));
        // The own-key passes counted so far judged the key served until now;
        // they are no evidence about the one served from here on (M8-C65).
        // No pass is in flight, so none is counted half-way through. A fresh
        // pass is requested so readiness follows the switch without waiting
        // for the periodic interval.
        self.state.own_key_missing_passes = 0;
        self.publish();
        shared.wake.notify_one();
        SwitchAnswer::Installed
    }

    fn on_stage(&mut self, output: StageOutput) {
        match output {
            StageOutput::ColdTimeout => self.finish_without_candidate(PassConclusion::ColdTimeout),
            StageOutput::Fetched(shared, Ok(fetched)) => match self.candidate_verifier() {
                Ok(candidate) => {
                    let last_persisted = self.state.last_persisted_version_state.clone();
                    if let Some(pass) = self.pass.as_mut() {
                        pass.stage = PassStage::Verifying(Box::pin(shared.verify_stage(
                            fetched,
                            candidate,
                            last_persisted,
                            pass.request.until,
                        )));
                    }
                }
                // The durable fences could not be applied to the candidate:
                // nothing is verified below them, so the pass fails closed.
                Err(error) => self.fail_pass(MembershipRuntimeError::Membership(error)),
            },
            StageOutput::Fetched(_, Err(error)) => self.fail_pass(error),
            StageOutput::Concluded(output) => self.conclude_pass(output),
        }
    }

    /// The verifier a pass verifies against: a copy of the live verifier as
    /// it is when the checkpoint arrives, with every fence raised to what the
    /// durable store already holds.
    ///
    /// The two differ after a pass that wrote a fence and then failed before
    /// it had a candidate to install -- a catalog read failure or a later
    /// failed write, after the checkpoint fence was persisted (M6-C276).
    /// That pass's verifier is dropped, and the live one keeps the evidence
    /// its admissions rest on, so it is not replaced.  Verifying the next
    /// pass against it alone would accept a checkpoint or record at or below
    /// a version the store has already fenced -- which a restarted process,
    /// starting from the store, refuses -- and report a lower one as a failed
    /// write.  Raising a fence here never lowers one and accepts no bytes.
    fn candidate_verifier(&self) -> Result<MembershipVerifier, MembershipError> {
        let mut candidate = MembershipVerifier::clone(&self.state.verifier);
        if let Some(persisted) = self.state.last_persisted_version_state.clone() {
            candidate.restore_version_state(persisted)?;
        }
        Ok(candidate)
    }

    /// Conclude the pass in flight as failed before it had a candidate.
    fn fail_pass(&mut self, error: MembershipRuntimeError) {
        self.finish_without_candidate(PassConclusion::Failed(error));
    }

    fn finish_without_candidate(&mut self, conclusion: PassConclusion) {
        self.conclude_pass(PassOutput {
            conclusion,
            notes: PassNotes {
                last_persisted: self.state.last_persisted_version_state.clone(),
                local_gap: None,
                publisher_outage: false,
            },
        });
    }

    /// A retry starts only before the first successful admission. Prepare
    /// the directory off the watch lock, then decide at the publication
    /// boundary. An overdue write still raises the verifier's fences, but
    /// never installs a trust window or increments the ready generation.
    fn publish_cold_ready(
        &mut self,
        install: ReadyInstall,
        until: tokio::time::Instant,
    ) -> Option<MembershipSnapshot> {
        debug_assert_eq!(self.state.generation, 0);
        debug_assert!(self.state.active_peers.is_empty());
        let checkpoint = install.checkpoint;
        let mut candidate = self.state.clone();
        let (snapshot, invalidations) = candidate.install_ready(install);
        debug_assert!(invalidations.is_empty());
        let result = Ok(snapshot);
        candidate.count_own_key_missing_pass(&result);
        candidate.count_surrender_evidence(&result, None, false, Instant::now());
        if let Some(shared) = self.shared.upgrade() {
            let next = Arc::new(candidate.published(self.liveness));
            let settling = shared.settling.get().and_then(Weak::upgrade);
            if shared.published.send_if_modified(|current| {
                // The previous publication was unready, so settling cannot
                // have been continuous across this change.
                if let Some(readiness) = settling {
                    readiness.interrupt_settling();
                }
                if tokio::time::Instant::now() >= until {
                    return false;
                }
                *current = next;
                true
            }) {
                self.state = candidate;
                return result.ok();
            }
        }
        self.state.verifier = candidate.verifier;
        self.state.evidence = self.state.evidence.checkpoint_verified(checkpoint);
        None
    }

    /// Install what the pass concluded, count it, publish, dispatch its
    /// invalidations, answer its caller, and start whatever waited for it.
    fn conclude_pass(&mut self, output: PassOutput) {
        let PassOutput { conclusion, notes } = output;
        self.state.last_persisted_version_state = notes.last_persisted;
        let mut invalidations = Vec::new();
        let until = self.pass.as_ref().and_then(|pass| pass.request.until);
        let mut cold_timeout = false;
        let result = match conclusion {
            // Cancelled while this pass was in flight: it installs
            // `Cancelled` (through `mark_error` below), never the readiness
            // it concluded.  Its verifier is kept, because the pass has
            // already written that verifier's fences to the durable store
            // and the in-memory fences must not read lower than those.
            PassConclusion::Unready(install, _) if self.cancelled => {
                self.state.verifier = Arc::new(install.verifier);
                Err(MembershipRuntimeError::Cancelled)
            }
            PassConclusion::Ready(install) if self.cancelled => {
                self.state.verifier = Arc::new(install.verifier);
                Err(MembershipRuntimeError::Cancelled)
            }
            PassConclusion::Failed(_) | PassConclusion::ColdTimeout if self.cancelled => {
                Err(MembershipRuntimeError::Cancelled)
            }
            PassConclusion::ColdTimeout => {
                cold_timeout = true;
                Err(MembershipRuntimeError::NotReady)
            }
            PassConclusion::Failed(error) => Err(error),
            PassConclusion::Unready(install, error) => {
                invalidations.extend(self.state.install_unready(*install));
                Err(error)
            }
            PassConclusion::Ready(install) => {
                if let Some(deadline) = until {
                    self.publish_cold_ready(*install, deadline).ok_or_else(|| {
                        cold_timeout = true;
                        MembershipRuntimeError::NotReady
                    })
                } else {
                    let (snapshot, revalidated) = self.state.install_ready(*install);
                    invalidations.extend(revalidated);
                    Ok(snapshot)
                }
            }
        };
        if let Err(error) = &result {
            invalidations.extend(self.state.mark_error(error));
        }
        // A successful cold retry already counted and published its state.
        let publish = until.is_none() || result.is_err();
        if publish {
            self.state.count_own_key_missing_pass(&result);
            self.state.count_surrender_evidence(
                &result,
                notes.local_gap,
                notes.publisher_outage,
                Instant::now(),
            );
        }
        // Stamp the refusal before observers can see it, even if delivery
        // of the answer or polling the receiver is delayed.
        let answer = match result {
            _ if cold_timeout => ReconcileAnswer::ColdTimeout,
            Err(MembershipRuntimeError::Membership(
                error @ MembershipError::EqualVersionConflict { .. },
            )) if crate::relay_beacon::ROLLING_UPDATE => ReconcileAnswer::EqualVersionRefusal {
                error,
                refused_at: tokio::time::Instant::now(),
            },
            result => ReconcileAnswer::Complete(result),
        };
        if publish {
            self.publish();
        }
        if matches!(&answer, ReconcileAnswer::Complete(Ok(_)))
            && crate::relay_beacon::ROLLING_UPDATE
            && let Some(shared) = self.shared.upgrade()
            && let Some(store) = shared.version_store.as_ref()
        {
            store.save_record_digests(self.state.verifier.record_digests());
        }
        dispatch_invalidations(invalidations);
        if let Some(pass) = self.pass.take() {
            let _ = pass.request.reply.send(answer);
        }
        while self.pass.is_none() {
            let Some(command) = self.gated.pop_front() else {
                break;
            };
            self.run_gated(command);
        }
    }
}

impl Drop for MembershipOwner {
    /// However the owning task ends, the last state it publishes fails
    /// closed: `Unready(Cancelled)`, no admission, every active admission's
    /// edge cancelled, and an owner state other than `Live`.  Nothing can
    /// change the published state afterwards, so a `Ready` left behind would
    /// stay `Ready` with nobody to expire or revoke it.
    ///
    /// The task ends in three ways: its last runtime handle was dropped
    /// (nobody is left to read the publication, the edges are still
    /// cancelled); its Tokio runtime shut down under a live handle
    /// (`Stopped`); or it panicked, which only an invalidation callback can
    /// make it do (`Failed`).  Callbacks are not run from here: one may be
    /// the panic being unwound.
    fn drop(&mut self) {
        self.liveness = if std::thread::panicking() {
            MembershipOwnerState::Failed
        } else {
            MembershipOwnerState::Stopped
        };
        self.cancelled = true;
        self.state.readiness = MembershipReadiness::Unready(MembershipUnreadyReason::Cancelled);
        let invalidations = self
            .state
            .invalidate_active(Utc::now(), PeerInvalidationReason::RuntimeCancelled);
        let revoked = invalidations.len();
        self.publish();
        for invalidation in invalidations {
            invalidation.edge.invalidate(invalidation.reason);
        }
        // Dropped once, so logged once.
        if self.liveness == MembershipOwnerState::Failed {
            tracing::error!(
                revoked_admissions = revoked,
                "membership owner task panicked; the runtime is unready and \
                 refuses every admission until the process restarts"
            );
        }
    }
}

/// Cancel every admission first, then tell the callbacks.  A callback that
/// panics takes the owning task down with it; by then no admission in this
/// batch is still live, and the task's `Drop` revokes the rest.
fn dispatch_invalidations(invalidations: Vec<Invalidation>) {
    for invalidation in &invalidations {
        invalidation.edge.invalidate(invalidation.reason);
    }
    for invalidation in invalidations {
        if let Some(callback) = invalidation.callback {
            callback(invalidation.identity, invalidation.reason);
        }
    }
}

struct Invalidation {
    identity: PeerIdentity,
    edge: AdmissionEdge,
    callback: Option<PeerInvalidationCallback>,
    reason: PeerInvalidationReason,
}

impl RuntimeState {
    /// The signed wall-clock trust boundary of the last `Ready` pass.
    fn trust_expires_at(&self) -> Option<DateTime<Utc>> {
        self.evidence.trust().map(|trust| trust.expires_at)
    }

    /// The monotonic deadline of the last `Ready` pass.
    fn trust_deadline(&self) -> Option<Instant> {
        self.evidence.trust().map(|trust| trust.deadline)
    }

    fn snapshot(&self) -> MembershipSnapshot {
        membership_snapshot(
            &self.verifier,
            self.readiness.clone(),
            self.generation,
            self.evidence,
            self.active_peers.len(),
        )
    }

    /// The immutable copy of this state that readers sample.
    fn published(&self, owner: MembershipOwnerState) -> PublishedState {
        PublishedState {
            owner,
            verifier: Arc::clone(&self.verifier),
            readiness: self.readiness.clone(),
            generation: self.generation,
            evidence: self.evidence,
            version_fences: fences_in_force(
                self.verifier.version_state(),
                self.last_persisted_version_state.as_ref(),
            ),
            active_peer_deadlines: self
                .active_peers
                .values()
                .map(|peer| peer.admission.deadline.expires_at)
                .collect(),
            own_key_missing_passes: self.own_key_missing_passes,
            node_omitted_passes: self.node_omitted_passes,
            below_minimum_since: self.below_minimum_since,
            below_minimum_persisted: self.below_minimum_persisted,
            prolonged_unready: self.prolonged_unready,
            last_counted_unready_pass: self.last_counted_unready_pass,
            surrender_bounds: self.surrender_bounds,
        }
    }

    /// Admit an mTLS-authenticated peer against the live verified state.
    fn admit_peer(
        &mut self,
        identity: PeerIdentity,
        now_wall: DateTime<Utc>,
        now_mono: Instant,
    ) -> (
        Result<(PeerAdmission, Admitted), MembershipRuntimeError>,
        Vec<Invalidation>,
    ) {
        let state = self;
        let mut invalidations = state.expire_if_needed(now_wall, now_mono);
        let result = (|| {
            if !matches!(state.readiness, MembershipReadiness::Ready) {
                return Err(MembershipRuntimeError::NotReady);
            }
            let binding = state
                .verifier
                .bind_peer(
                    &identity.node_id,
                    &identity.boot_id,
                    &identity.spki_sha256,
                    now_wall,
                )
                .map_err(|_| MembershipRuntimeError::PeerRejected)?;
            let trust_deadline = state
                .trust_deadline()
                .ok_or(MembershipRuntimeError::CheckpointExpired)?;
            if trust_deadline <= now_mono {
                state.readiness =
                    MembershipReadiness::Unready(MembershipUnreadyReason::CheckpointExpired);
                invalidations.extend(
                    state.invalidate_active(now_wall, PeerInvalidationReason::TrustExpired),
                );
                return Err(MembershipRuntimeError::CheckpointExpired);
            }
            let record_version = state
                .verifier
                .retained_membership(&identity.node_id)
                .map(|membership| membership.record().record_version)
                .ok_or(MembershipRuntimeError::PeerRejected)?;
            let peer_deadline = monotonic_deadline(now_wall, now_mono, binding.valid_until());
            if peer_deadline <= now_mono {
                return Err(MembershipRuntimeError::PeerRejected);
            }
            // The wall-clock expiry is the signed trust boundary. Keep
            // the original monotonic admission deadline on a refresh:
            // independently converting the same signed expiry from a
            // later receipt instant can move the resulting Instant
            // backwards by transport/clock-conversion drift.
            let admission_trust_expires_at = state
                .trust_expires_at()
                .ok_or(MembershipRuntimeError::CheckpointExpired)?
                .min(binding.valid_until());
            // Forwarded streams on one authenticated peer share one
            // process-local admission edge. Reusing the active admission
            // is essential: replacing it for every pooled H3 stream
            // would cancel the previous stream as a false membership
            // change. Never reuse after invalidation, expiry, a binding
            // revision, or a genuinely shortened signed trust boundary.
            if let Some(previous) = state.active_peers.get(&identity)
                && previous.record_version == record_version
                && previous.admission.binding() == &binding
                && !previous.admission.is_invalidated()
                && !previous.admission.deadline.is_expired()
                && admission_trust_expires_at >= previous.admission.deadline.trust_expires_at()
            {
                return Ok((previous.admission.clone(), Admitted::Again));
            }
            if !state.active_peers.contains_key(&identity)
                && state.active_peers.len() >= MAX_MEMBERSHIP_RECORDS
            {
                return Err(MembershipRuntimeError::PeerRejected);
            }
            let deadline = AdmissionDeadline {
                started_at: now_mono,
                expires_at: trust_deadline.min(peer_deadline),
                // Retain the wall-clock signed boundary used for reuse
                // and revalidation. The monotonic deadline above remains
                // anchored to this admission and is never extended by a
                // later checkpoint receipt.
                trust_expires_at: admission_trust_expires_at,
            };
            let admission = PeerAdmission {
                identity: identity.clone(),
                binding,
                deadline,
                invalidation: AdmissionEdge::live(CancellationToken::new()),
                expiry: SharedAdmissionExpiry::new(
                    deadline.expires_at,
                    Some(deadline.trust_expires_at),
                ),
            };
            if let Some(previous) = state.active_peers.insert(
                identity.clone(),
                ActivePeer {
                    admission: admission.clone(),
                    record_version,
                },
            ) {
                invalidations.push(Invalidation {
                    identity: identity.clone(),
                    edge: previous.admission.invalidation,
                    callback: state.callback.clone(),
                    reason: PeerInvalidationReason::MembershipChanged,
                });
            }
            Ok((admission, Admitted::Newly))
        })();
        (result, invalidations)
    }

    /// Install a candidate that verified a checkpoint and concluded unready.
    fn install_unready(&mut self, install: UnreadyInstall) -> Vec<Invalidation> {
        self.verifier = Arc::new(install.verifier);
        self.readiness = MembershipReadiness::Unready(install.reason);
        self.evidence = self.evidence.checkpoint_verified(install.checkpoint);
        self.invalidate_active(install.checkpoint.verified_at, install.invalidation_reason)
    }

    /// Install a candidate that concluded `Ready` and re-check every active
    /// admission against it.
    fn install_ready(&mut self, install: ReadyInstall) -> (MembershipSnapshot, Vec<Invalidation>) {
        self.verifier = Arc::new(install.verifier);
        self.readiness = MembershipReadiness::Ready;
        self.generation = self.generation.saturating_add(1);
        self.evidence = self.evidence.ready(install.checkpoint, install.trust);
        let invalidations = self.revalidate_active(
            install.records_received_wall,
            install.records_received_mono,
            PeerInvalidationReason::MembershipChanged,
        );
        (self.snapshot(), invalidations)
    }

    /// Install the unready reason a failed pass maps to, and invalidate the
    /// active admissions where that reason withdraws them.
    fn mark_error(&mut self, error: &MembershipRuntimeError) -> Vec<Invalidation> {
        if matches!(
            error,
            MembershipRuntimeError::NotReady | MembershipRuntimeError::PeerRejected
        ) {
            return Vec::new();
        }
        let reason = match error {
            MembershipRuntimeError::Authority(_) => MembershipUnreadyReason::UnknownAuthority,
            MembershipRuntimeError::Source(MembershipSourceError::Catalog) => {
                MembershipUnreadyReason::CatalogUnavailable
            }
            MembershipRuntimeError::Source(MembershipSourceError::Cancelled) => {
                MembershipUnreadyReason::Cancelled
            }
            MembershipRuntimeError::Source(
                MembershipSourceError::TooManyRecords
                | MembershipSourceError::InvalidRecordEnvelope,
            ) => MembershipUnreadyReason::MembershipRejected,
            MembershipRuntimeError::Membership(MembershipError::UnknownPublisherKey(_)) => {
                MembershipUnreadyReason::UnknownAuthority
            }
            MembershipRuntimeError::Membership(_) => MembershipUnreadyReason::MembershipRejected,
            MembershipRuntimeError::Persistence(_) | MembershipRuntimeError::PersistenceTimeout => {
                MembershipUnreadyReason::PersistenceUnavailable
            }
            MembershipRuntimeError::CheckpointExpired => MembershipUnreadyReason::CheckpointExpired,
            MembershipRuntimeError::Cancelled => MembershipUnreadyReason::Cancelled,
            MembershipRuntimeError::NotReady | MembershipRuntimeError::PeerRejected => {
                unreachable!("handled before readiness mapping")
            }
            MembershipRuntimeError::InvalidConfiguration | MembershipRuntimeError::Join => {
                MembershipUnreadyReason::UnknownAuthority
            }
        };
        self.readiness = MembershipReadiness::Unready(reason);
        match reason {
            MembershipUnreadyReason::UnknownAuthority => {
                self.invalidate_active(Utc::now(), PeerInvalidationReason::AuthorityUnknown)
            }
            MembershipUnreadyReason::MembershipRejected => {
                self.invalidate_active(Utc::now(), PeerInvalidationReason::MembershipRevoked)
            }
            MembershipUnreadyReason::CheckpointExpired => {
                self.invalidate_active(Utc::now(), PeerInvalidationReason::TrustExpired)
            }
            MembershipUnreadyReason::PersistenceUnavailable => {
                self.invalidate_active(Utc::now(), PeerInvalidationReason::PersistenceUnavailable)
            }
            MembershipUnreadyReason::Cancelled => {
                self.invalidate_active(Utc::now(), PeerInvalidationReason::RuntimeCancelled)
            }
            _ => Vec::new(),
        }
    }

    /// Count this completed pass toward the own-key surrender (M7-C181).
    ///
    /// Only a pass that itself reached the `MissingLocalKey` conclusion counts:
    /// that branch is the one that installs `Unready(MissingLocalKey)` and
    /// returns `PeerRejected`, and `mark_error` leaves readiness alone for
    /// `PeerRejected`. Every other outcome -- `Ready`, a checkpoint fetch or
    /// catalog read failure, a rejected or expired record, a missing local
    /// record -- resets the count. The owning task counts each pass as it
    /// concludes, so passes are counted in the order they completed.
    fn count_own_key_missing_pass(
        &mut self,
        result: &Result<MembershipSnapshot, MembershipRuntimeError>,
    ) {
        let concluded_missing_key = matches!(result, Err(MembershipRuntimeError::PeerRejected))
            && self.readiness
                == MembershipReadiness::Unready(MembershipUnreadyReason::MissingLocalKey);
        self.own_key_missing_passes = if concluded_missing_key {
            self.own_key_missing_passes.saturating_add(1)
        } else {
            0
        };
    }

    /// Count this completed pass toward the local-membership (M7-C182) and
    /// prolonged-unready (M7-C184) surrenders. The owning task counts each
    /// pass after installing its readiness, so passes are counted in the
    /// order they completed.
    fn count_surrender_evidence(
        &mut self,
        result: &Result<MembershipSnapshot, MembershipRuntimeError>,
        gap: Option<LocalMembershipGap>,
        publisher_outage: bool,
        now: Instant,
    ) {
        let state = self;
        // M7-C186: a shared control-plane outage -- the checkpoint authority
        // unreachable, or the publisher no longer re-signing any record --
        // makes every relay unready alike. Surrendering devices then only
        // moves them to relays that are just as unready, so such a pass
        // neither advances the publish-race run nor accrues unready time.
        let shared_outage = publisher_outage
            || matches!(
                result,
                Err(MembershipRuntimeError::Authority(error)) if error.is_shared_outage()
            );
        let missing_local_membership = state.readiness
            == MembershipReadiness::Unready(MembershipUnreadyReason::MissingLocalMembership);

        // Case (a): a checkpoint that omits this node, pass-confirmed.
        state.node_omitted_passes =
            if missing_local_membership && gap == Some(LocalMembershipGap::NodeOmitted) {
                state.node_omitted_passes.saturating_add(1)
            } else {
                0
            };

        // Case (b): a record below the checkpoint's minimum, time-confirmed
        // between the first and the latest pass that each observed it.
        if missing_local_membership
            && gap == Some(LocalMembershipGap::BelowMinimum)
            && !shared_outage
        {
            let since = *state.below_minimum_since.get_or_insert(now);
            state.below_minimum_persisted = now.saturating_duration_since(since);
        } else {
            state.below_minimum_since = None;
            state.below_minimum_persisted = Duration::ZERO;
        }

        // M7-C184: unready while the catalog is reachable.
        match state.readiness {
            MembershipReadiness::Ready | MembershipReadiness::Starting => {
                state.prolonged_unready = Duration::ZERO;
                state.last_counted_unready_pass = None;
            }
            MembershipReadiness::Unready(reason) => {
                let counted = reason.counts_toward_prolonged_unready() && !shared_outage;
                if counted && let Some(previous) = state.last_counted_unready_pass {
                    state.prolonged_unready = state
                        .prolonged_unready
                        .saturating_add(now.saturating_duration_since(previous));
                }
                state.last_counted_unready_pass = counted.then_some(now);
            }
        }
    }

    /// Apply trust expiry to the owned state: a passed trust window makes
    /// the runtime read as [`readiness_after_trust_expiry`] gives and
    /// invalidates every admission, and otherwise each admission past its
    /// own deadline is invalidated.
    /// Readers compute the same transition for themselves from the published
    /// deadlines ([`PublishedState::view_at`]); this is where it becomes
    /// state and where its invalidations are produced.
    fn expire_if_needed(
        &mut self,
        now: DateTime<Utc>,
        monotonic_now: Instant,
    ) -> Vec<Invalidation> {
        if trust_window_expired(self.evidence, &self.verifier, now, monotonic_now) {
            self.readiness = readiness_after_trust_expiry(&self.readiness);
            return self.invalidate_active(now, PeerInvalidationReason::TrustExpired);
        }
        let expired = self
            .active_peers
            .iter()
            .filter(|(_, peer)| peer.admission.deadline.expires_at <= monotonic_now)
            .map(|(identity, _)| identity.clone())
            .collect::<Vec<_>>();
        expired
            .into_iter()
            .filter_map(|identity| {
                self.active_peers
                    .remove(&identity)
                    .map(|peer| (identity, peer))
            })
            .map(|(identity, peer)| Invalidation {
                identity,
                edge: peer.admission.invalidation,
                callback: self.callback.clone(),
                reason: PeerInvalidationReason::TrustExpired,
            })
            .collect()
    }

    fn invalidate_active(
        &mut self,
        _now: DateTime<Utc>,
        reason: PeerInvalidationReason,
    ) -> Vec<Invalidation> {
        let active = std::mem::take(&mut self.active_peers);
        active
            .into_iter()
            .map(|(identity, peer)| Invalidation {
                identity,
                edge: peer.admission.invalidation,
                callback: self.callback.clone(),
                reason,
            })
            .collect()
    }

    /// Re-check every active admission against a freshly installed verified
    /// directory.
    ///
    /// **M7-C80.** A re-signed record for an unchanged node, boot, key,
    /// endpoint and server name, at a higher record version and with a trust
    /// boundary that did not shrink, is the publisher renewing the authority
    /// the admission already rests on. Invalidating it there killed every
    /// in-flight peer stream at every routine re-sign. Such an admission is
    /// now *re-bound*: it keeps its cancellation token, so the streams riding
    /// it survive, and takes the new record version, the new binding and the
    /// new deadline -- exactly what a fresh admission would get from the same
    /// evidence, but never earlier than the deadline it already had.
    ///
    /// Anything else still invalidates: a binding that no longer verifies
    /// (revoked or removed key), a changed key, endpoint or server name, a
    /// shrunk signed boundary, or a passed deadline.
    fn revalidate_active(
        &mut self,
        now: DateTime<Utc>,
        now_mono: Instant,
        default_reason: PeerInvalidationReason,
    ) -> Vec<Invalidation> {
        let mut invalidations = Vec::new();
        let peers = std::mem::take(&mut self.active_peers);
        for (identity, mut peer) in peers {
            let current = self.verifier.bind_peer(
                &identity.node_id,
                &identity.boot_id,
                &identity.spki_sha256,
                now,
            );
            let current_version = self
                .verifier
                .retained_membership(&identity.node_id)
                .map(|membership| membership.record().record_version);
            let binding_changed = match current.as_ref() {
                Ok(binding) => !same_peer_binding(binding, peer.admission.binding()),
                Err(_) => true,
            };
            // Compare the signed wall-clock trust boundary. Recomputing a
            // monotonic deadline from each refresh receipt is not a valid
            // shrink test and can spuriously revoke an unchanged admission.
            let trust_deadline_shrank = self
                .trust_expires_at()
                .zip(current.as_ref().ok())
                .is_none_or(|(expires_at, binding)| {
                    expires_at.min(binding.valid_until())
                        < peer.admission.deadline.trust_expires_at()
                });
            // Reconcile may observe the old deadline before an expiry sweep
            // does. Keep that positive evidence for both the re-bind refusal
            // and its cause: the new candidate cannot turn an expired
            // admission into a membership change or revocation (M6-C232).
            let deadline_expired = peer.admission.deadline.is_expired();
            let permitted = rebind_permitted(RebindCheck {
                previous_version: peer.record_version,
                current_version,
                binding_changed,
                trust_deadline_shrank,
                deadline_expired,
            });
            match current {
                Ok(binding) if permitted => {
                    let signed_boundary = self
                        .trust_expires_at()
                        .map_or(binding.valid_until(), |expires_at| {
                            expires_at.min(binding.valid_until())
                        });
                    // Re-convert only when the signed boundary actually
                    // moved later. An unchanged boundary keeps the monotonic
                    // deadline it was first converted to: re-converting the
                    // same wall-clock instant from each reconcile's receipt
                    // and keeping the latest would ratchet it later by
                    // clock-conversion drift, past the peer's own conversion
                    // of the same boundary (the M7-C86 trust-expiry race).
                    let renewed = renewed_deadline(
                        peer.admission.deadline.expires_at,
                        signed_boundary > peer.admission.deadline.trust_expires_at(),
                        self.trust_deadline(),
                        monotonic_deadline(now, now_mono, binding.valid_until()),
                    );
                    peer.admission.deadline = AdmissionDeadline {
                        started_at: peer.admission.deadline.started_at,
                        expires_at: renewed,
                        trust_expires_at: signed_boundary,
                    };
                    peer.admission.expiry.set(renewed, signed_boundary);
                    peer.admission.binding = binding;
                    if let Some(version) = current_version {
                        peer.record_version = version;
                    }
                    self.active_peers.insert(identity, peer);
                }
                current => {
                    invalidations.push(Invalidation {
                        identity,
                        edge: peer.admission.invalidation,
                        callback: self.callback.clone(),
                        reason: if deadline_expired {
                            PeerInvalidationReason::TrustExpired
                        } else if current.is_err() {
                            PeerInvalidationReason::MembershipRevoked
                        } else {
                            default_reason
                        },
                    });
                }
            }
        }
        invalidations
    }
}

fn membership_snapshot(
    verifier: &MembershipVerifier,
    readiness: MembershipReadiness,
    generation: u64,
    evidence: VerifiedEvidence,
    active_peer_count: usize,
) -> MembershipSnapshot {
    let mut memberships = verifier
        .retained_memberships()
        .into_iter()
        .filter_map(|membership| redacted_membership(verifier, membership))
        .collect::<Vec<_>>();
    memberships.sort_by(|left, right| left.node_id.cmp(&right.node_id));
    memberships.truncate(MAX_MEMBERSHIP_RECORDS);
    let checkpoint = evidence.checkpoint();
    let trust = evidence.trust();
    MembershipSnapshot {
        readiness,
        generation,
        checkpoint_version: checkpoint.map(|checkpoint| checkpoint.version),
        checkpoint_expires_at: checkpoint.map(|checkpoint| checkpoint.expires_at),
        trust_expires_at: trust.map(|trust| trust.expires_at),
        trust_deadline_ms: trust.map(|trust| crate::runtime::monotonic_millis_at(trust.deadline)),
        last_verified_at: checkpoint.map(|checkpoint| checkpoint.verified_at),
        membership_count: memberships.len(),
        active_peer_count,
        memberships,
    }
}

fn redacted_membership(
    verifier: &MembershipVerifier,
    membership: VerifiedMembership,
) -> Option<RedactedMembershipSnapshot> {
    let checkpoint = verifier.fresh_checkpoint(Utc::now()).ok()?;
    let minimum = checkpoint
        .checkpoint()
        .minimum_versions
        .get(membership.node_id())
        .copied()?;
    if membership.record().record_version < minimum {
        return None;
    }
    Some(RedactedMembershipSnapshot {
        node_id: membership.node_id().to_owned(),
        record_version: membership.record().record_version,
        publisher_key_id: membership.publisher_key_id().to_owned(),
        key_ids: membership
            .keys()
            .iter()
            .map(|key| key.key_id.clone())
            .collect(),
        spki_sha256: membership
            .keys()
            .iter()
            .map(|key| key.spki_sha256.clone())
            .collect(),
        valid_until: membership.record().expires_at,
    })
}

/// The facts one re-bind decision rests on (M7-C80).
#[derive(Clone, Copy, Debug)]
struct RebindCheck {
    previous_version: u64,
    current_version: Option<u64>,
    binding_changed: bool,
    trust_deadline_shrank: bool,
    deadline_expired: bool,
}

/// Whether an active admission may be re-bound to freshly verified evidence
/// instead of invalidated. Every clause fails closed: a missing or lower
/// record version, a changed binding identity, a shrunk signed boundary or
/// an already-passed deadline each forbid the re-bind. The verifier already
/// refuses a lower or equal-version record, so the version clause is defence
/// in depth and is witnessed by a unit test rather than through a record.
const fn rebind_permitted(check: RebindCheck) -> bool {
    let version_ok = match check.current_version {
        Some(version) => version >= check.previous_version,
        None => false,
    };
    let deadline_ok = !check.deadline_expired;
    version_ok && !check.binding_changed && !check.trust_deadline_shrank && deadline_ok
}

/// The monotonic deadline of a re-bound admission. It is re-converted only
/// when the signed boundary moved later -- re-converting an unchanged
/// boundary on every reconcile would ratchet it later by clock-conversion
/// drift -- and it is never moved earlier than the deadline it already had.
fn renewed_deadline(
    previous: Instant,
    boundary_moved_later: bool,
    local_trust_deadline: Option<Instant>,
    peer_deadline: Instant,
) -> Instant {
    if !boundary_moved_later {
        return previous;
    }
    let bounded =
        local_trust_deadline.map_or(peer_deadline, |deadline| deadline.min(peer_deadline));
    bounded.max(previous)
}

/// Whether two verified bindings name the same peer authority: node, boot,
/// key, SPKI, endpoint and server name. The signed validity window is
/// deliberately excluded; a re-sign renewing it is compared separately as a
/// trust boundary that must not shrink (M7-C80).
fn same_peer_binding(left: &VerifiedPeerBinding, right: &VerifiedPeerBinding) -> bool {
    left.node_id() == right.node_id()
        && left.boot_id() == right.boot_id()
        && left.key_id() == right.key_id()
        && left.spki_sha256() == right.spki_sha256()
        && left.peer_endpoint() == right.peer_endpoint()
        && left.server_name() == right.server_name()
}

fn monotonic_deadline(
    request_started_wall: DateTime<Utc>,
    request_started_mono: Instant,
    expires_at: DateTime<Utc>,
) -> Instant {
    match (expires_at - request_started_wall).to_std() {
        Ok(remaining) => request_started_mono
            .checked_add(remaining)
            .unwrap_or(request_started_mono),
        Err(_) => request_started_mono,
    }
}

fn map_checkpoint_error(error: MembershipError) -> MembershipRuntimeError {
    if matches!(
        error,
        MembershipError::InvalidTime
            | MembershipError::InvalidTimeWindow
            | MembershipError::LifetimeExceeded
            | MembershipError::IssuedInFuture
            | MembershipError::NotYetValid
            | MembershipError::Expired
    ) {
        MembershipRuntimeError::CheckpointExpired
    } else {
        MembershipRuntimeError::Membership(error)
    }
}

fn is_spki_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

/// Parsed, operator-configured HTTPS endpoint used by the rustls authority
/// client.  It contains no credentials and cannot be changed by a request.
#[derive(Clone, Debug, Eq, PartialEq)]
struct ParsedAuthorityEndpoint {
    uri: Uri,
    authority: String,
    host: String,
    port: u16,
    server_name: ServerName<'static>,
}

impl ParsedAuthorityEndpoint {
    fn parse(endpoint: &str) -> Result<Self, CheckpointAuthorityError> {
        if endpoint.is_empty()
            || endpoint.len() > MAX_AUTHORITY_ENDPOINT_BYTES
            || endpoint
                .bytes()
                .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
        {
            return Err(CheckpointAuthorityError::InvalidEndpoint);
        }
        let uri: Uri = endpoint
            .parse()
            .map_err(|_| CheckpointAuthorityError::InvalidEndpoint)?;
        if uri.scheme_str() != Some("https") || uri.query().is_some() {
            return Err(CheckpointAuthorityError::InvalidEndpoint);
        }
        let authority = uri
            .authority()
            .ok_or(CheckpointAuthorityError::InvalidEndpoint)?;
        if authority.as_str().contains('@') {
            return Err(CheckpointAuthorityError::InvalidEndpoint);
        }
        let authority_text = authority.as_str().to_owned();
        let authority_host = authority.host();
        let host = authority_host
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
            .unwrap_or(authority_host)
            .to_owned();
        if host.is_empty() {
            return Err(CheckpointAuthorityError::InvalidEndpoint);
        }
        let port = authority.port_u16().unwrap_or(443);
        if port == 0 {
            return Err(CheckpointAuthorityError::InvalidEndpoint);
        }
        let server_name = if let Ok(ip) = host.parse::<IpAddr>() {
            ServerName::IpAddress(ip.into())
        } else {
            ServerName::try_from(host.clone())
                .map_err(|_| CheckpointAuthorityError::InvalidEndpoint)?
        };
        Ok(Self {
            uri,
            authority: authority_text,
            host,
            port,
            server_name,
        })
    }

    fn request_target(&self) -> &str {
        self.uri
            .path_and_query()
            .map_or("/", |path_and_query| path_and_query.as_str())
    }
}

/// Actual HTTPS checkpoint authority adapter.  It uses rustls server
/// verification against the operator-provisioned CA bundle and Hyper's HTTP/1
/// client connection over a Tokio TCP/TLS stream.  There is no plaintext or
/// certificate-skipping fallback.
pub struct HttpsCheckpointAuthority {
    endpoint: ParsedAuthorityEndpoint,
    tls: Arc<ClientConfig>,
    timeout: Duration,
}

impl fmt::Debug for HttpsCheckpointAuthority {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HttpsCheckpointAuthority")
            .field("host", &self.endpoint.host)
            .field("port", &self.endpoint.port)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl HttpsCheckpointAuthority {
    /// Construct from an endpoint and PEM trust bundle.  The trust bundle is
    /// copied into rustls state; private keys are neither accepted nor needed.
    pub fn new(
        endpoint: impl AsRef<str>,
        trust_bundle_pem: &[u8],
        timeout: Duration,
    ) -> Result<Self, CheckpointAuthorityError> {
        let endpoint = ParsedAuthorityEndpoint::parse(endpoint.as_ref())?;
        if timeout.is_zero() || timeout > MAX_CHECKPOINT_REQUEST_TIMEOUT {
            return Err(CheckpointAuthorityError::InvalidRequest);
        }
        let roots = parse_root_certificates(trust_bundle_pem)?;
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut tls = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| CheckpointAuthorityError::InvalidTrustBundle)?
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        tls.resumption = rustls::client::Resumption::disabled();
        tls.enable_early_data = false;
        Ok(Self {
            endpoint,
            tls: Arc::new(tls),
            timeout,
        })
    }

    /// Construct a mutually authenticated HTTPS client. Invalid configured
    /// credentials fail here; neither construction nor requests fall back to
    /// an anonymous client. HTTPS identity is independent of signing trust.
    pub fn new_with_client_identity(
        endpoint: impl AsRef<str>,
        trust_bundle_pem: &[u8],
        client_certificate_pem: &[u8],
        client_private_key_pem: &[u8],
        timeout: Duration,
    ) -> Result<Self, CheckpointAuthorityError> {
        let endpoint = ParsedAuthorityEndpoint::parse(endpoint.as_ref())?;
        if timeout.is_zero() || timeout > MAX_CHECKPOINT_REQUEST_TIMEOUT {
            return Err(CheckpointAuthorityError::InvalidRequest);
        }
        // Preserve the distinct trust-bundle failure before loading identity.
        parse_root_certificates(trust_bundle_pem)?;
        let tls = tunnel_transport::load_direct_device_client_config_from_pem_with_alpn(
            client_certificate_pem,
            client_private_key_pem,
            trust_bundle_pem,
            &[b"http/1.1"],
        )
        .map_err(|_| CheckpointAuthorityError::InvalidClientIdentity)?;
        Ok(Self {
            endpoint,
            tls,
            timeout,
        })
    }

    /// Construct from the operator-provisioned cluster paths.
    pub fn from_cluster_config(cluster: &ClusterConfig) -> Result<Self, CheckpointAuthorityError> {
        let trust_bundle = std::fs::read(&cluster.checkpoint_authority_trust_path)
            .map_err(|_| CheckpointAuthorityError::InvalidTrustBundle)?;
        let timeout = Duration::from_secs(cluster.checkpoint_timeout_seconds);
        match (
            &cluster.checkpoint_authority_client_cert_chain,
            &cluster.checkpoint_authority_client_private_key,
        ) {
            (None, None) => Self::new(
                &cluster.checkpoint_authority_endpoint,
                &trust_bundle,
                timeout,
            ),
            (Some(chain), Some(key)) => {
                let certificate =
                    read_material(chain, RedisTlsMaterialKind::ClientCertificate, false)
                        .map_err(|_| CheckpointAuthorityError::InvalidClientIdentity)?;
                let private_key = read_material(key, RedisTlsMaterialKind::ClientPrivateKey, true)
                    .map_err(|_| CheckpointAuthorityError::InvalidClientIdentity)?;
                Self::new_with_client_identity(
                    &cluster.checkpoint_authority_endpoint,
                    &trust_bundle,
                    &certificate,
                    &private_key,
                    timeout,
                )
            }
            _ => Err(CheckpointAuthorityError::InvalidClientIdentity),
        }
    }

    async fn fetch_inner(
        &self,
        request: CheckpointRequest,
    ) -> Result<CheckpointResponse, CheckpointAuthorityError> {
        let body =
            serde_json::to_vec(&request).map_err(|_| CheckpointAuthorityError::InvalidRequest)?;
        let tcp = TcpStream::connect((self.endpoint.host.as_str(), self.endpoint.port))
            .await
            .map_err(|_| CheckpointAuthorityError::Transport)?;
        tcp.set_nodelay(true)
            .map_err(|_| CheckpointAuthorityError::Transport)?;
        let tls = TlsConnector::from(Arc::clone(&self.tls))
            .connect(self.endpoint.server_name.clone(), tcp)
            .await
            .map_err(|_| CheckpointAuthorityError::Transport)?;
        let io = TokioIo::new(tls);
        let (mut sender, connection) = http1::handshake(io)
            .await
            .map_err(|_| CheckpointAuthorityError::Transport)?;
        let mut driver = HttpDriver::spawn(connection);
        let request = Request::builder()
            .method(Method::POST)
            .uri(self.endpoint.request_target())
            .header("host", self.endpoint.authority.as_str())
            .header("content-type", "application/json")
            .header("accept", "application/json")
            .header("content-length", body.len().to_string())
            .body(Full::<Bytes>::from(Bytes::from(body)))
            .map_err(|_| CheckpointAuthorityError::InvalidRequest)?;
        let result = self.send_request(&mut sender, request).await;
        driver.shutdown().await;
        result
    }

    async fn send_request(
        &self,
        sender: &mut http1::SendRequest<Full<Bytes>>,
        request: Request<Full<Bytes>>,
    ) -> Result<CheckpointResponse, CheckpointAuthorityError> {
        let response = sender
            .send_request(request)
            .await
            .map_err(|_| CheckpointAuthorityError::Transport)?;
        if response.status() != StatusCode::OK {
            return Err(CheckpointAuthorityError::HttpStatus(
                response.status().as_u16(),
            ));
        }
        if let Some(content_length) = response.headers().get("content-length") {
            let content_length = content_length
                .to_str()
                .ok()
                .and_then(|value| value.parse::<usize>().ok())
                .ok_or(CheckpointAuthorityError::InvalidResponse)?;
            if content_length > MAX_CHECKPOINT_BYTES {
                return Err(CheckpointAuthorityError::BodyTooLarge);
            }
        }
        read_checkpoint_body(response.into_body()).await
    }
}

impl CheckpointAuthority for HttpsCheckpointAuthority {
    fn fetch_checkpoint<'a>(
        &'a self,
        request: CheckpointRequest,
    ) -> MembershipFuture<'a, Result<CheckpointResponse, CheckpointAuthorityError>> {
        Box::pin(async move {
            request.validate()?;
            match tokio::time::timeout(self.timeout, self.fetch_inner(request)).await {
                Ok(result) => result,
                Err(_) => Err(CheckpointAuthorityError::DeadlineExceeded),
            }
        })
    }
}

struct HttpDriver {
    task: Option<JoinHandle<Result<(), hyper::Error>>>,
}

impl HttpDriver {
    fn spawn<I>(connection: hyper::client::conn::http1::Connection<I, Full<Bytes>>) -> Self
    where
        I: hyper::rt::Read + hyper::rt::Write + Send + Unpin + 'static,
    {
        Self {
            task: Some(tokio::spawn(connection)),
        }
    }

    async fn shutdown(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
            let _ = task.await;
        }
    }
}

impl Drop for HttpDriver {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

async fn read_checkpoint_body(
    mut body: Incoming,
) -> Result<CheckpointResponse, CheckpointAuthorityError> {
    let mut bytes = Vec::with_capacity(MAX_CHECKPOINT_BYTES.min(4 * 1024));
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| CheckpointAuthorityError::InvalidResponse)?;
        let Ok(data) = frame.into_data() else {
            continue;
        };
        if bytes.len().saturating_add(data.len()) > MAX_CHECKPOINT_BYTES {
            return Err(CheckpointAuthorityError::BodyTooLarge);
        }
        bytes.extend_from_slice(&data);
    }
    CheckpointResponse::new(bytes).map_err(|_| CheckpointAuthorityError::InvalidResponse)
}

fn parse_root_certificates(pem: &[u8]) -> Result<RootCertStore, CheckpointAuthorityError> {
    let mut reader = std::io::BufReader::new(pem);
    let certificates = tunnel_transport::pem::certs(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| CheckpointAuthorityError::InvalidTrustBundle)?;
    let mut roots = RootCertStore::empty();
    for certificate in certificates {
        roots
            .add(certificate)
            .map_err(|_| CheckpointAuthorityError::InvalidTrustBundle)?;
    }
    if roots.is_empty() {
        return Err(CheckpointAuthorityError::InvalidTrustBundle);
    }
    Ok(roots)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn a_late_membership_save_is_joined_and_still_fails_the_pass() {
        let (release, blocked) = tokio::sync::oneshot::channel();
        let (completed, mut finished) = tokio::sync::oneshot::channel();
        let mut pass = std::pin::pin!(Shared::save_with_deadline(move |_| {
            blocked.blocking_recv().expect("release the simulated save");
            completed.send(()).expect("completion observer");
            Ok(())
        }));
        // Start the blocking task and poll the timeout through expiry before
        // allowing the writer to report success. No wall-clock sleeps.
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(pass.as_mut().poll(&mut cx).is_pending());
        tokio::time::advance(MAX_MEMBERSHIP_PERSISTENCE_TIMEOUT + Duration::from_millis(1)).await;
        assert!(pass.as_mut().poll(&mut cx).is_pending());
        release.send(()).expect("writer still waiting");
        assert!(matches!(
            pass.await,
            Err(MembershipRuntimeError::PersistenceTimeout)
        ));
        finished
            .try_recv()
            .expect("writer completed before pass returned");
    }

    fn rebind_check() -> RebindCheck {
        RebindCheck {
            previous_version: 3,
            current_version: Some(4),
            binding_changed: false,
            trust_deadline_shrank: false,
            deadline_expired: false,
        }
    }

    /// M7-C80: every clause of the re-bind guard fails closed on its own.
    #[test]
    fn every_rebind_clause_fails_closed_on_its_own() {
        assert!(
            rebind_permitted(rebind_check()),
            "control: a clean re-sign re-binds"
        );
        let mut equal = rebind_check();
        equal.current_version = Some(3);
        assert!(rebind_permitted(equal), "the same version still re-binds");
        type Mutation = fn(&mut RebindCheck);
        let cases: [(&str, Mutation); 5] = [
            ("a lower version", |c| c.current_version = Some(2)),
            ("a missing record", |c| c.current_version = None),
            ("a changed binding", |c| c.binding_changed = true),
            ("a shrunk boundary", |c| c.trust_deadline_shrank = true),
            ("a passed deadline", |c| c.deadline_expired = true),
        ];
        for (name, mutate) in cases {
            let mut check = rebind_check();
            mutate(&mut check);
            assert!(!rebind_permitted(check), "M7-C80: {name} was re-bound");
        }
    }

    /// M7-C80: a renewal never moves a deadline earlier, and an unchanged
    /// signed boundary keeps the deadline it was first converted to.
    #[test]
    fn a_renewed_deadline_is_never_earlier_and_unchanged_boundaries_keep_theirs() {
        let base = Instant::now();
        let previous = base + Duration::from_secs(10);
        let earlier = base + Duration::from_secs(9);
        let later = base + Duration::from_secs(20);
        assert_eq!(
            renewed_deadline(previous, true, Some(earlier), later),
            previous,
            "M7-C80: a renewal moved the deadline earlier than it already was"
        );
        assert_eq!(renewed_deadline(previous, true, None, earlier), previous);
        assert_eq!(renewed_deadline(previous, true, Some(later), later), later);
        assert_eq!(
            renewed_deadline(previous, true, Some(later + Duration::from_secs(1)), later),
            later,
            "the peer boundary still bounds the renewal"
        );
        assert_eq!(
            renewed_deadline(previous, false, Some(later), later),
            previous,
            "an unchanged boundary keeps its first conversion"
        );
    }

    #[test]
    fn request_rejects_invalid_nonce() {
        let request = CheckpointRequest {
            deployment_id: "deployment".into(),
            deployment_incarnation: "incarnation".into(),
            nonce: "short".into(),
        };
        assert_eq!(
            request.validate(),
            Err(CheckpointAuthorityError::InvalidRequest)
        );
    }

    #[test]
    fn local_spki_pin_is_bounded_and_lower_case() {
        let policy = PrivateEndpointPolicy::private_ip_only();
        let config = MembershipRuntimeConfig::new(
            "deployment",
            "incarnation",
            "relay-a",
            "fresh-boot",
            policy,
            Duration::from_secs(60),
            Duration::from_secs(20),
            Duration::from_secs(5),
            Duration::from_secs(2),
            Duration::from_secs(1),
        )
        .expect("runtime config");
        assert!(
            config
                .clone()
                .with_local_spki_sha256("A".repeat(64))
                .is_err()
        );
        assert!(config.with_local_spki_sha256("a".repeat(64)).is_ok());
    }

    #[test]
    fn endpoint_requires_https_and_rejects_credentials() {
        assert_eq!(
            ParsedAuthorityEndpoint::parse("http://authority.example/checkpoint"),
            Err(CheckpointAuthorityError::InvalidEndpoint)
        );
        assert_eq!(
            ParsedAuthorityEndpoint::parse("https://user:pass@authority.example/checkpoint"),
            Err(CheckpointAuthorityError::InvalidEndpoint)
        );
    }

    #[test]
    fn endpoint_normalizes_bracketed_ipv6_for_connect_and_sni() {
        let endpoint =
            ParsedAuthorityEndpoint::parse("https://[::1]:9443/checkpoint").expect("endpoint");
        assert_eq!(endpoint.host, "::1");
        assert_eq!(endpoint.port, 9_443);
        assert_eq!(endpoint.request_target(), "/checkpoint");
    }

    #[test]
    fn monotonic_deadline_never_extends_from_receipt_time() {
        let wall = Utc::now();
        let monotonic = Instant::now();
        let deadline = monotonic_deadline(wall, monotonic, wall + ChronoDuration::seconds(10));
        assert!(deadline <= monotonic + Duration::from_secs(10));
    }

    struct TestCheckpointAuthority;

    impl CheckpointAuthority for TestCheckpointAuthority {
        fn fetch_checkpoint<'a>(
            &'a self,
            _request: CheckpointRequest,
        ) -> MembershipFuture<'a, Result<CheckpointResponse, CheckpointAuthorityError>> {
            Box::pin(async { Err(CheckpointAuthorityError::Cancelled) })
        }
    }

    fn dispatcher_test_runtime() -> Arc<MembershipRuntime> {
        let config = MembershipRuntimeConfig::new(
            "dispatcher-deployment",
            "dispatcher-incarnation",
            "relay-a",
            "boot-a",
            PrivateEndpointPolicy::private_ip_only(),
            Duration::from_secs(60),
            Duration::from_secs(20),
            Duration::from_secs(5),
            Duration::from_secs(2),
            Duration::from_secs(1),
        )
        .expect("dispatcher runtime config");
        MembershipRuntime::with_source(
            Arc::new(StaticMembershipSource::new(Vec::new()).expect("empty test source")),
            Arc::new(TestCheckpointAuthority),
            config,
            [TrustedPublisherKey::new("dispatcher-publisher", [0x11; 32])
                .expect("dispatcher publisher")],
        )
        .expect("dispatcher runtime")
    }

    #[test]
    fn invalidation_dispatcher_keeps_first_trust_expiry_reason() {
        let identity = PeerIdentity::new("peer-a", "boot-a", "test-spki");
        let edge = AdmissionEdge::live(CancellationToken::new());
        let cancellation = PeerAdmissionCancellation {
            edge: edge.clone(),
            expires_at: None,
        };

        dispatch_invalidations(vec![Invalidation {
            identity: identity.clone(),
            edge: edge.clone(),
            callback: None,
            reason: PeerInvalidationReason::TrustExpired,
        }]);
        assert!(cancellation.is_cancelled());
        assert_eq!(
            cancellation.reason(),
            Some(PeerInvalidationReason::TrustExpired)
        );

        dispatch_invalidations(vec![Invalidation {
            identity,
            edge,
            callback: None,
            reason: PeerInvalidationReason::MembershipChanged,
        }]);
        assert_eq!(
            cancellation.reason(),
            Some(PeerInvalidationReason::TrustExpired)
        );
    }

    /// A mutator is answered only after the snapshot that reflects it is
    /// published, so the caller's next read sees its own write; and nothing
    /// is admitted, and nothing reads as Ready, before a pass has verified
    /// signed evidence.
    #[tokio::test]
    async fn a_mutator_is_answered_after_its_snapshot_is_published() {
        let runtime = dispatcher_test_runtime();
        assert_eq!(runtime.readiness(), MembershipReadiness::Starting);

        let bounds = SurrenderBounds {
            local_record_below_minimum: Duration::from_secs(3),
            prolonged_unready: Duration::from_secs(7),
        };
        runtime.set_surrender_bounds(bounds).await;
        assert_eq!(runtime.surrender_bounds(), bounds);

        let refused = runtime
            .admit_peer(PeerIdentity::new("peer-a", "boot-a", "test-spki"))
            .await;
        assert!(matches!(refused, Err(MembershipRuntimeError::NotReady)));

        // The test authority refuses every fetch: the pass fails closed and
        // the reply follows the published unready state.
        let failed = runtime.reconcile_once().await;
        assert!(matches!(failed, Err(MembershipRuntimeError::Authority(_))));
        assert_eq!(
            runtime.readiness(),
            MembershipReadiness::Unready(MembershipUnreadyReason::UnknownAuthority)
        );
        assert_eq!(runtime.snapshot().active_peer_count, 0);
        assert_eq!(runtime.surrender_bounds(), bounds);
    }

    /// The anti-rollback fences are restored by the owning task and are in
    /// the published state when the caller is answered; a fence is never
    /// lowered by a later restore.
    #[tokio::test]
    async fn restored_version_fences_are_published_and_never_lowered() {
        let runtime = dispatcher_test_runtime();
        let mut fences = runtime.version_state();
        fences.checkpoint_version = Some(9);
        runtime
            .restore_version_state(fences.clone())
            .await
            .expect("a higher fence is restored");
        assert_eq!(runtime.version_state(), fences);

        let mut lower = fences.clone();
        lower.checkpoint_version = Some(3);
        let _ = runtime.restore_version_state(lower).await;
        assert_eq!(
            runtime.version_state().checkpoint_version,
            Some(9),
            "a restore lowered the checkpoint version fence"
        );
    }

    /// The readiness the owning task last published, without the read-time
    /// expiry the public readers apply on top of it.
    fn latched(runtime: &MembershipRuntime) -> MembershipReadiness {
        runtime.published().readiness.clone()
    }

    fn live_invalidation(
        peer: &str,
        callback: Option<PeerInvalidationCallback>,
    ) -> (PeerAdmissionCancellation, Invalidation) {
        let edge = AdmissionEdge::live(CancellationToken::new());
        (
            PeerAdmissionCancellation {
                edge: edge.clone(),
                expires_at: None,
            },
            Invalidation {
                identity: PeerIdentity::new(peer, "boot-a", "test-spki"),
                edge,
                callback,
                reason: PeerInvalidationReason::MembershipRevoked,
            },
        )
    }

    /// A `Ready` conclusion for `owner`, verified against a copy of its
    /// verifier as it is now.
    fn ready_conclusion(owner: &MembershipOwner) -> PassOutput {
        let now = Utc::now();
        PassOutput {
            conclusion: PassConclusion::Ready(Box::new(ReadyInstall {
                verifier: MembershipVerifier::clone(&owner.state.verifier),
                checkpoint: VerifiedCheckpoint {
                    version: 1,
                    expires_at: now + ChronoDuration::seconds(60),
                    verified_at: now,
                },
                trust: TrustWindow {
                    expires_at: now + ChronoDuration::seconds(60),
                    deadline: Instant::now() + Duration::from_secs(60),
                },
                records_received_wall: now,
                records_received_mono: Instant::now(),
            })),
            notes: PassNotes {
                last_persisted: None,
                local_gap: None,
                publisher_outage: false,
            },
        }
    }

    const EVIDENCE_DEPLOYMENT: &str = "evidence-deployment";
    const EVIDENCE_INCARNATION: &str = "evidence-incarnation";
    const EVIDENCE_NODE: &str = "relay-a";
    const SERVED_SPKI: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const SUCCESSOR_SPKI: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    /// A runtime serving `SERVED_SPKI`, and a copy of its verifier that has
    /// verified a fresh synthetic checkpoint and this node's record.  The
    /// record approves `SUCCESSOR_SPKI` only, so a pass over this evidence
    /// concludes `MissingLocalKey` while the successor is approved.
    fn evidence_runtime() -> (Arc<MembershipRuntime>, MembershipVerifier) {
        evidence_runtime_for(&[(EVIDENCE_NODE, SUCCESSOR_SPKI)])
    }

    fn evidence_runtime_for(
        nodes: &[(&str, &str)],
    ) -> (Arc<MembershipRuntime>, MembershipVerifier) {
        evidence_runtime_with_overlap(nodes, None)
    }

    const OVERLAP_SPKI: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

    fn evidence_runtime_with_overlap(
        nodes: &[(&str, &str)],
        peer_expiry: Option<DateTime<Utc>>,
    ) -> (Arc<MembershipRuntime>, MembershipVerifier) {
        use tunnel_cluster::membership::{
            MEMBERSHIP_SCHEMA_VERSION, MembershipCheckpoint, MembershipIssuer, MembershipRecord,
            RELAY_PEER_ROLE, RelayKey,
        };

        let (issuer, _private_key) =
            MembershipIssuer::generate("evidence-publisher").expect("synthetic issuer");
        let config = MembershipRuntimeConfig::new(
            EVIDENCE_DEPLOYMENT,
            EVIDENCE_INCARNATION,
            EVIDENCE_NODE,
            "boot-a",
            PrivateEndpointPolicy::private_ip_only(),
            Duration::from_secs(60),
            Duration::from_secs(20),
            Duration::from_secs(5),
            Duration::from_secs(2),
            Duration::from_secs(1),
        )
        .expect("evidence runtime config")
        .with_local_spki_sha256(SERVED_SPKI)
        .expect("synthetic served SPKI");
        let runtime = MembershipRuntime::with_source(
            Arc::new(StaticMembershipSource::new(Vec::new()).expect("empty test source")),
            Arc::new(TestCheckpointAuthority),
            config,
            [TrustedPublisherKey::new(
                "evidence-publisher",
                issuer.public_key().expect("issuer public key"),
            )
            .expect("evidence publisher")],
        )
        .expect("evidence runtime");

        let now = Utc::now();
        let not_before = now - ChronoDuration::seconds(1);
        let expires_at = now + ChronoDuration::seconds(30);
        let checkpoint = issuer
            .sign_checkpoint_bytes(MembershipCheckpoint {
                schema_version: MEMBERSHIP_SCHEMA_VERSION,
                deployment_id: EVIDENCE_DEPLOYMENT.to_owned(),
                deployment_incarnation: EVIDENCE_INCARNATION.to_owned(),
                checkpoint_version: 1,
                nonce: "evidence-nonce-0001".to_owned(),
                minimum_versions: nodes
                    .iter()
                    .map(|&(node, _)| (node.to_owned(), 1))
                    .collect(),
                issued_at: not_before,
                not_before,
                expires_at,
            })
            .expect("synthetic signed checkpoint");
        let mut verifier = MembershipVerifier::clone(&runtime.published().verifier);
        verifier
            .verify_checkpoint(&checkpoint, "evidence-nonce-0001", now)
            .expect("the synthetic checkpoint verifies");
        for (index, &(node, pin)) in nodes.iter().enumerate() {
            let mut keys = vec![RelayKey {
                key_id: "relay-key-2".to_owned(),
                spki_sha256: pin.to_owned(),
                not_before,
                expires_at,
                revoked: false,
            }];
            if node != EVIDENCE_NODE
                && let Some(expiry) = peer_expiry
            {
                keys[0].expires_at = expiry;
                keys.push(RelayKey {
                    key_id: "relay-key-3".to_owned(),
                    spki_sha256: OVERLAP_SPKI.to_owned(),
                    not_before,
                    expires_at,
                    revoked: false,
                });
            }
            let record = issuer
                .sign_membership_bytes(MembershipRecord {
                    schema_version: MEMBERSHIP_SCHEMA_VERSION,
                    deployment_id: EVIDENCE_DEPLOYMENT.to_owned(),
                    deployment_incarnation: EVIDENCE_INCARNATION.to_owned(),
                    node_id: node.to_owned(),
                    record_version: 1,
                    roles: vec![RELAY_PEER_ROLE.to_owned()],
                    peer_endpoint: format!("10.0.0.{}:8443", index + 1),
                    server_name: format!("10.0.0.{}", index + 1),
                    keys,
                    issued_at: not_before,
                    not_before,
                    expires_at,
                })
                .expect("synthetic signed membership");
            verifier
                .verify_membership(&record, now)
                .expect("the synthetic record verifies");
        }
        (runtime, verifier)
    }

    fn pass_notes() -> PassNotes {
        PassNotes {
            last_persisted: None,
            local_gap: None,
            publisher_outage: false,
        }
    }

    fn evidence_checkpoint() -> VerifiedCheckpoint {
        let now = Utc::now();
        VerifiedCheckpoint {
            version: 1,
            expires_at: now + ChronoDuration::seconds(30),
            verified_at: now,
        }
    }

    /// A `Ready` conclusion over `verifier` whose trust window is still open
    /// on the wall clock and has `deadline` as its monotonic end.
    fn ready_over(verifier: &MembershipVerifier, deadline: Instant) -> PassOutput {
        let now = Utc::now();
        PassOutput {
            conclusion: PassConclusion::Ready(Box::new(ReadyInstall {
                verifier: verifier.clone(),
                checkpoint: evidence_checkpoint(),
                trust: TrustWindow {
                    expires_at: now + ChronoDuration::seconds(30),
                    deadline,
                },
                records_received_wall: now,
                records_received_mono: Instant::now(),
            })),
            notes: pass_notes(),
        }
    }

    /// What a pass that verified everything and found the served key
    /// unapproved by this node's own record concludes.
    fn missing_local_key_over(verifier: &MembershipVerifier) -> PassOutput {
        PassOutput {
            conclusion: PassConclusion::Unready(
                Box::new(UnreadyInstall {
                    verifier: verifier.clone(),
                    reason: MembershipUnreadyReason::MissingLocalKey,
                    checkpoint: evidence_checkpoint(),
                    invalidation_reason: PeerInvalidationReason::MembershipRevoked,
                }),
                MembershipRuntimeError::PeerRejected,
            ),
            notes: pass_notes(),
        }
    }

    /// M6-C276 (1): the trust window of an earlier `Ready` pass lapsing must
    /// not replace the `MissingLocalKey` a later pass concluded.  Before the
    /// fix a read past the window answered `CheckpointExpired`, and once the
    /// owning task applied it the confirmed own-key surrender and the
    /// approval of the staged successor both went away until the next pass.
    #[tokio::test]
    async fn a_lapsed_trust_window_keeps_the_local_conclusion_of_a_later_pass() {
        let (runtime, verifier) = evidence_runtime();
        let mut owner = MembershipOwner::new(&runtime.shared);
        let window_end = Instant::now() + Duration::from_secs(20);
        let after_window = window_end + Duration::from_secs(1);
        let missing_key = MembershipReadiness::Unready(MembershipUnreadyReason::MissingLocalKey);
        let expired = MembershipReadiness::Unready(MembershipUnreadyReason::CheckpointExpired);
        let approved = LocalKeyApproval::Approved { record_version: 1 };

        owner.conclude_pass(ready_over(&verifier, window_end));
        assert_eq!(latched(&runtime), MembershipReadiness::Ready);
        // Control: the window does lapse, and a `Ready` relay reads expired.
        assert_eq!(
            runtime
                .published()
                .view_at(Utc::now(), after_window)
                .readiness,
            expired
        );

        for _ in 0..OWN_KEY_SURRENDER_CONFIRMATIONS {
            owner.conclude_pass(missing_local_key_over(&verifier));
        }
        assert_eq!(latched(&runtime), missing_key);
        assert!(runtime.own_key_surrender_required());
        assert_eq!(runtime.local_key_approval(SUCCESSOR_SPKI), approved);
        assert!(
            runtime.published().evidence.trust().is_some(),
            "the unready pass dropped the window this test lapses"
        );

        // A reader past the window still answers what the latest pass found.
        let view = runtime.published().view_at(Utc::now(), after_window);
        assert_eq!(
            view.readiness, missing_key,
            "a read past the earlier Ready pass's window replaced the later pass's conclusion"
        );
        assert_eq!(view.active_peer_count, 0);

        // And so does the owning task once it applies that expiry.
        let invalidations = owner.state.expire_if_needed(Utc::now(), after_window);
        owner.publish();
        dispatch_invalidations(invalidations);
        assert_eq!(
            latched(&runtime),
            missing_key,
            "the owning task's expiry sweep replaced the later pass's conclusion"
        );
        assert!(
            runtime.own_key_surrender_required(),
            "the confirmed own-key surrender was withdrawn by a lapsed older window"
        );
        assert_eq!(
            runtime.local_key_approval(SUCCESSOR_SPKI),
            approved,
            "the staged successor stopped being approved when an older window lapsed"
        );
    }

    /// M6-C276 (1), the other side: a lapsed window still overwrites every
    /// reason that is not a later pass's conclusion about this relay's own
    /// record, and still withdraws the admissions such a reason left alone.
    #[tokio::test]
    async fn a_lapsed_trust_window_still_expires_every_other_readiness() {
        let expired = MembershipReadiness::Unready(MembershipUnreadyReason::CheckpointExpired);
        for kept in [
            MembershipUnreadyReason::MissingLocalKey,
            MembershipUnreadyReason::MissingLocalMembership,
        ] {
            let kept = MembershipReadiness::Unready(kept);
            assert_eq!(readiness_after_trust_expiry(&kept), kept);
        }
        for current in [
            MembershipReadiness::Starting,
            MembershipReadiness::Ready,
            MembershipReadiness::Unready(MembershipUnreadyReason::UnknownAuthority),
            MembershipReadiness::Unready(MembershipUnreadyReason::CheckpointExpired),
            MembershipReadiness::Unready(MembershipUnreadyReason::CatalogUnavailable),
            MembershipReadiness::Unready(MembershipUnreadyReason::MembershipRejected),
            MembershipReadiness::Unready(MembershipUnreadyReason::PersistenceUnavailable),
            MembershipReadiness::Unready(MembershipUnreadyReason::Cancelled),
        ] {
            assert_eq!(
                readiness_after_trust_expiry(&current),
                expired,
                "{current:?}"
            );
        }

        // A failed catalog read after `Ready` leaves the admission standing;
        // the window lapsing must still end it and read `CheckpointExpired`.
        let (runtime, verifier) = evidence_runtime();
        let mut owner = MembershipOwner::new(&runtime.shared);
        let window_end = Instant::now() + Duration::from_secs(20);
        let after_window = window_end + Duration::from_secs(1);
        owner.conclude_pass(ready_over(&verifier, window_end));
        let (admitted, _) = owner.state.admit_peer(
            PeerIdentity::new(EVIDENCE_NODE, "boot-b", SUCCESSOR_SPKI),
            Utc::now(),
            Instant::now(),
        );
        let (admission, _) = admitted.expect("the ready runtime admits the approved peer key");
        owner.conclude_pass(PassOutput {
            conclusion: PassConclusion::Failed(MembershipRuntimeError::Source(
                MembershipSourceError::Catalog,
            )),
            notes: pass_notes(),
        });
        assert_eq!(
            latched(&runtime),
            MembershipReadiness::Unready(MembershipUnreadyReason::CatalogUnavailable)
        );
        assert!(!admission.is_invalidated());

        assert_eq!(
            runtime
                .published()
                .view_at(Utc::now(), after_window)
                .readiness,
            expired
        );
        let invalidations = owner.state.expire_if_needed(Utc::now(), after_window);
        owner.publish();
        dispatch_invalidations(invalidations);
        assert_eq!(latched(&runtime), expired);
        assert!(admission.is_invalidated());
    }

    /// A catalog outage preserves the existing admission and can recover
    /// before either the refresh loop or the one-second rebalancer runs.
    #[tokio::test]
    async fn even_out_observes_catalog_loss_with_unchanged_signed_routes() {
        use crate::even_out::{EvenOut, LOOK, RelayLoad};
        use crate::peer_runtime::peer_readiness::PeerListenerState;

        let (runtime, verifier) =
            evidence_runtime_for(&[(EVIDENCE_NODE, SERVED_SPKI), ("relay-b", SUCCESSOR_SPKI)]);
        let mut owner = MembershipOwner::new(&runtime.shared);
        let window = Instant::now() + Duration::from_secs(20);
        owner.conclude_pass(ready_over(&verifier, window));
        let (admitted, _) = owner.state.admit_peer(
            PeerIdentity::new("relay-b", "boot-b", SUCCESSOR_SPKI),
            Utc::now(),
            Instant::now(),
        );
        let (admission, _) = admitted.expect("admit signed peer");
        let targets = || {
            runtime
                .verified_peer_route_targets()
                .into_iter()
                .filter(|route| route.node_id() != EVIDENCE_NODE)
                .collect::<Vec<_>>()
        };
        let signed = targets();
        assert_eq!(signed.len(), 1);
        let readiness = Arc::new(PeerReadiness::new(1).expect("capacity"));
        runtime.track_settling(&readiness);
        readiness.set_listener_state(PeerListenerState::Bound);
        readiness.set_available_capacity(1).await;
        let revision = readiness
            .replace_required_routes_with_revision(signed.clone())
            .await
            .expect("signed routes");
        let observe = async |at| {
            let load = RelayLoad {
                held: 0,
                ready_for: 60,
            };
            assert!(
                readiness
                    .record_probe_with_load_at(
                        revision,
                        &signed[0],
                        SUCCESSOR_SPKI,
                        Some((load, at))
                    )
                    .await
                    .expect("count")
            );
            readiness.peer_loads(signed.clone())
        };
        let now = Instant::now();
        let initial = observe(now).await;
        let mut even = EvenOut::new(10);
        even.went(100, 0);
        let start = now.checked_sub(LOOK * 31).expect("settled");
        assert_eq!(even.may_go_for(start, true, &initial), 0);
        assert_eq!(even.may_go_for(now, true, &initial), 10);
        even.went(90, 10);

        // A normal renewal cannot restart settling.
        owner.conclude_pass(ready_over(&verifier, window));
        assert!(readiness.confirms_loads(&initial));
        owner.conclude_pass(PassOutput {
            conclusion: PassConclusion::Failed(MembershipRuntimeError::Source(
                MembershipSourceError::Catalog,
            )),
            notes: pass_notes(),
        });
        assert_eq!(
            latched(&runtime),
            MembershipReadiness::Unready(MembershipUnreadyReason::CatalogUnavailable)
        );
        assert!(!admission.is_invalidated());
        owner.conclude_pass(ready_over(&verifier, window));
        assert_eq!(runtime.readiness(), MembershipReadiness::Ready);
        assert!(
            !admission.is_invalidated(),
            "same admitted peer after recovery"
        );
        assert_eq!(targets(), signed);
        assert!(readiness.is_ready_for(&signed));
        let recovered = readiness.peer_loads(signed.clone());
        assert_eq!(initial.samples, recovered.samples);
        assert_eq!(initial.generation, recovered.generation);
        assert_ne!(initial.ready_period, recovered.ready_period);
        assert!(!readiness.confirms_loads(&initial), "old queued decision");
        assert!(readiness.confirms_loads(&recovered));

        let again = now + LOOK;
        assert_eq!(even.may_go_for(again, true, &recovered), 0);
        assert_eq!(even.load(again).expect("new count").ready_for, 0);
        for seconds in [29, 30] {
            let at = again + LOOK * seconds;
            let refreshed = observe(at).await;
            assert_eq!(
                even.may_go_for(at, true, &refreshed),
                if seconds == 30 { 10 } else { 0 }
            );
            assert_eq!(even.load(at).expect("local load").ready_for, seconds);
        }

        // A ready directory can also withdraw the proved pin and return
        // to the previous one before a single route refresh occurs.
        let (_, changed) =
            evidence_runtime_for(&[(EVIDENCE_NODE, SERVED_SPKI), ("relay-b", &"c".repeat(64))]);
        let before = readiness.peer_loads(signed.clone());
        owner.conclude_pass(ready_over(&changed, window));
        assert_eq!(runtime.readiness(), MembershipReadiness::Ready);
        assert!(!readiness.is_ready_for(&targets()));
        owner.conclude_pass(ready_over(&verifier, window));
        assert_eq!(targets(), signed);
        assert!(!readiness.confirms_loads(&before), "temporary pin change");
    }

    /// An overlapping key preserves the signed route while its proven pin
    /// expires. A renewal during that gap can restore the exact old target.
    #[tokio::test]
    async fn even_out_rechecks_the_proven_peer_key_at_publication() {
        use crate::even_out::RelayLoad;
        use crate::peer_runtime::peer_readiness::PeerListenerState;

        for (proven, tolerance) in [(SUCCESSOR_SPKI, 0), (OVERLAP_SPKI, 0), (SUCCESSOR_SPKI, 1)] {
            let nodes = [(EVIDENCE_NODE, SERVED_SPKI), ("relay-b", SUCCESSOR_SPKI)];
            let expiry = Utc::now() + ChronoDuration::seconds(10);
            let (runtime, old) = evidence_runtime_with_overlap(&nodes, Some(expiry));
            let (_, new) =
                evidence_runtime_with_overlap(&nodes, Some(expiry + ChronoDuration::seconds(10)));
            let mut owner = MembershipOwner::new(&runtime.shared);
            let window = Instant::now() + Duration::from_secs(25);
            owner.conclude_pass(ready_over(&old, window));
            let targets = |directory: &MembershipVerifier, at| {
                route_targets_at(directory, at)
                    .into_iter()
                    .filter(|target| target.node_id() != EVIDENCE_NODE)
                    .collect::<Vec<_>>()
            };
            let signed = targets(&old, Utc::now());
            assert_eq!(signed.len(), 1);
            assert_eq!(signed[0].approved_spki_sha256().len(), 2);
            assert_eq!(targets(&new, expiry), signed);
            let readiness = Arc::new(
                PeerReadiness::new(1)
                    .expect("capacity")
                    .tolerating(tolerance),
            );
            runtime.track_settling(&readiness);
            readiness.set_listener_state(PeerListenerState::Bound);
            readiness.set_available_capacity(1).await;
            let revision = readiness
                .replace_required_routes_with_revision(signed.clone())
                .await
                .expect("overlap");
            let sample = (
                RelayLoad {
                    held: 17,
                    ready_for: 60,
                },
                Instant::now(),
            );
            assert!(
                readiness
                    .record_probe_with_load_at(revision, &signed[0], proven, Some(sample))
                    .await
                    .expect("proven key")
            );
            let before = readiness.peer_loads(signed.clone());
            assert!(readiness.confirms_loads(&before));
            let remaining = targets(&old, expiry);
            assert_eq!(remaining.len(), 1);
            assert_eq!(
                remaining[0].approved_spki_sha256(),
                &[OVERLAP_SPKI.to_owned()]
            );
            let stays_ready = proven == OVERLAP_SPKI || tolerance > 0;
            assert_eq!(readiness.is_ready_for(&remaining), stays_ready);
            let PassConclusion::Ready(install) = ready_over(&new, window).conclusion else {
                panic!("renewed keys");
            };
            let (_, invalidations) = owner.state.install_ready(*install);
            assert!(invalidations.is_empty());
            owner.publish_at_boundary(|| (expiry, Instant::now()));
            assert!(readiness.is_ready_for(&signed));
            assert_eq!(readiness.confirms_loads(&before), stays_ready);
            let after = readiness.peer_loads(signed);
            assert_eq!(before.ready_period == after.ready_period, stays_ready);
            assert!(readiness.confirms_loads(&after));
        }
    }

    /// Renew the same directory while the previous trust deadline passes.
    /// A synchronous reader may still have its old snapshot. The delayed
    /// owner expiry sweep sees the renewal in either case.
    #[tokio::test]
    async fn even_out_observes_trust_expiry_at_publication_and_at_admission() {
        use crate::peer_runtime::peer_readiness::PeerListenerState;

        let (runtime, verifier) = evidence_runtime_for(&[(EVIDENCE_NODE, SERVED_SPKI)]);
        let mut owner = MembershipOwner::new(&runtime.shared);
        let readiness = Arc::new(PeerReadiness::new(1).expect("capacity"));
        runtime.track_settling(&readiness);
        readiness.set_listener_state(PeerListenerState::Bound);
        readiness.set_available_capacity(1).await;
        readiness
            .replace_required_routes([])
            .await
            .expect("only self");
        assert!(readiness.is_ready_for(&[]));
        let period = || readiness.peer_loads(Vec::new()).ready_period;

        for observed in [false, true] {
            let window = Instant::now() + Duration::from_secs(10);
            owner.conclude_pass(ready_over(&verifier, window));
            let old = runtime.published();
            let before = period();
            let mut partial = owner.state.published(owner.liveness);
            partial.active_peer_deadlines.push(Instant::now());
            let one = runtime.expiry_view(&partial, Utc::now(), Instant::now());
            assert!(one.owner_must_expire);
            assert_eq!(one.readiness, MembershipReadiness::Ready);
            assert_eq!(
                period(),
                before,
                "individual admission expiry is not a relay outage"
            );
            assert!(old.permits_settling(
                &readiness,
                EVIDENCE_NODE,
                Utc::now(),
                Instant::now(),
                &mut None
            ));
            let renewal = ready_over(&verifier, window + Duration::from_secs(10));
            let PassConclusion::Ready(install) = renewal.conclusion else {
                panic!("fresh trust");
            };
            let (_, invalidations) = owner.state.install_ready(*install);
            assert!(invalidations.is_empty());

            owner.publish_at_boundary(|| {
                assert_eq!(period(), before, "both directory checks passed");
                if observed {
                    let view = runtime.expiry_view(&old, Utc::now(), window);
                    assert_eq!(
                        view.readiness,
                        MembershipReadiness::Unready(MembershipUnreadyReason::CheckpointExpired)
                    );
                    assert_ne!(
                        period(),
                        before,
                        "admission invalidates settled evidence immediately"
                    );
                }
                (Utc::now(), window)
            });
            assert_ne!(
                period(),
                before,
                "the write itself must catch an unobserved expiry"
            );
            owner.expire();
            assert_eq!(runtime.readiness(), MembershipReadiness::Ready);
            let fresh = period();
            owner.publish();
            assert_eq!(period(), fresh, "continuous trust preserves settled time");
        }
    }

    /// Task row MPATH-04: the first stream of a peer is a change that readers
    /// see.  A later one is not, so it neither copies the state for them nor
    /// wakes the refresh loop.
    #[tokio::test]
    async fn mpath04_only_a_new_peer_admission_is_published() {
        let (runtime, verifier) = evidence_runtime();
        let mut owner = MembershipOwner::new(&runtime.shared);
        let window_end = Instant::now() + Duration::from_secs(20);
        owner.conclude_pass(ready_over(&verifier, window_end));
        let mut admit = |spki: &str| {
            let (reply, mut answer) = oneshot::channel();
            owner.on_command(Command::AdmitPeer {
                identity: PeerIdentity::new(EVIDENCE_NODE, "boot-b", spki),
                reply,
            });
            answer.try_recv().expect("answered")
        };
        let mut changes = runtime.changes();
        let published = |changes: &mut MembershipChanges| {
            let changed = changes.0.has_changed().expect("the runtime is held");
            changes.0.mark_unchanged();
            changed
        };
        changes.0.mark_unchanged();
        let first = admit(SUCCESSOR_SPKI).expect("admitted");
        assert!(published(&mut changes));
        assert_eq!(runtime.published().active_peer_deadlines.len(), 1);
        let second = admit(SUCCESSOR_SPKI).expect("admitted again");
        assert!(!published(&mut changes));
        assert!(!first.is_invalidated() && !second.is_invalidated());
        // A refusal is published as before.
        assert!(admit("another-key").is_err());
        assert!(published(&mut changes));
    }

    /// A callback that panics on the first admission of a batch must not
    /// leave the later ones live, and the owning task it takes down must be
    /// visible through the runtime handle, reading fail-closed.
    #[tokio::test]
    async fn a_panicking_callback_leaves_no_admission_live_and_latches_owner_failure() {
        let runtime = dispatcher_test_runtime();
        let mut owner = MembershipOwner::new(&runtime.shared);
        // Control: the owner can publish Ready, so the assertions below can
        // fail.
        owner.conclude_pass(ready_conclusion(&owner));
        assert_eq!(latched(&runtime), MembershipReadiness::Ready);
        assert_eq!(runtime.owner_state(), MembershipOwnerState::Live);

        let called = Arc::new(AtomicBool::new(false));
        let panicking: PeerInvalidationCallback = {
            let called = Arc::clone(&called);
            Arc::new(move |_: PeerIdentity, _: PeerInvalidationReason| {
                called.store(true, Ordering::Release);
                panic!("synthetic callback panic");
            })
        };
        let (first, first_invalidation) = live_invalidation("peer-a", Some(panicking));
        let (second, second_invalidation) = live_invalidation("peer-b", None);
        let (third, third_invalidation) = live_invalidation("peer-c", None);
        let task = tokio::spawn(async move {
            let _owner = owner;
            dispatch_invalidations(vec![
                first_invalidation,
                second_invalidation,
                third_invalidation,
            ]);
        });
        let joined = task.await;
        assert!(
            joined.is_err_and(|error| error.is_panic()),
            "the callback did not panic the owning task"
        );
        assert!(called.load(Ordering::Acquire));
        for (name, cancellation) in [("first", &first), ("second", &second), ("third", &third)] {
            assert!(
                cancellation.is_cancelled(),
                "the {name} admission stayed live after the callback panicked"
            );
            assert_eq!(
                cancellation.reason(),
                Some(PeerInvalidationReason::MembershipRevoked)
            );
        }
        assert_eq!(runtime.owner_state(), MembershipOwnerState::Failed);
        assert_eq!(
            latched(&runtime),
            MembershipReadiness::Unready(MembershipUnreadyReason::Cancelled)
        );
        assert_eq!(runtime.snapshot().active_peer_count, 0);
        assert!(runtime.verified_peer_route_targets().is_empty());
    }

    /// An owning task dropped without a panic (its Tokio runtime shut down)
    /// while it had published `Ready` leaves the runtime reading not-ready.
    #[test]
    fn a_dropped_owner_leaves_readers_failed_closed() {
        let tokio_runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");
        let runtime = dispatcher_test_runtime();
        let stand_in = tokio_runtime.block_on(async {
            // Start the real owning task, then publish `Ready` the only way
            // these tests can: through a stand-in owner's concluded pass.
            let bounds = runtime.surrender_bounds();
            runtime.set_surrender_bounds(bounds).await;
            let mut owner = MembershipOwner::new(&runtime.shared);
            owner.conclude_pass(ready_conclusion(&owner));
            owner
        });
        assert_eq!(latched(&runtime), MembershipReadiness::Ready);
        assert_eq!(runtime.owner_state(), MembershipOwnerState::Live);

        // The real owning task is dropped, not panicking, with the runtime
        // handle still held.
        drop(tokio_runtime);
        assert_eq!(runtime.owner_state(), MembershipOwnerState::Stopped);
        assert_eq!(
            latched(&runtime),
            MembershipReadiness::Unready(MembershipUnreadyReason::Cancelled)
        );
        assert_ne!(runtime.readiness(), MembershipReadiness::Ready);
        assert_eq!(
            runtime.local_key_approval("test-spki"),
            LocalKeyApproval::NotReady
        );
        assert!(runtime.verified_peer_route_targets().is_empty());

        // Later commands are refused rather than hanging.
        let later = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");
        let refused = later.block_on(runtime.reconcile_once());
        assert!(matches!(refused, Err(MembershipRuntimeError::Cancelled)));
        drop(stand_in);
        assert_eq!(
            latched(&runtime),
            MembershipReadiness::Unready(MembershipUnreadyReason::Cancelled)
        );
    }

    /// Hold a verified retry as if its last durable save were completing.
    /// Leave the caller unpolled until after the deadline in every case.
    #[tokio::test(start_paused = true)]
    async fn cold_retry_deadline_is_decided_by_the_publishing_owner() {
        for seconds in [24, 25, 26] {
            let (runtime, verifier) = evidence_runtime();
            let mut owner = MembershipOwner::new(&runtime.shared);
            let refused = MembershipReadiness::Unready(MembershipUnreadyReason::MembershipRejected);
            owner.state.readiness = refused.clone();
            owner.publish();
            let deadline = tokio::time::Instant::now() + Duration::from_secs(25);
            let (reply, mut answer) = oneshot::channel();
            owner.on_command(Command::Reconcile(ReconcileRequest {
                until: Some(deadline),
                reply,
            }));
            let mut output = ready_over(&verifier, Instant::now() + Duration::from_secs(60));
            let persisted = verifier.version_state();
            output.notes.last_persisted = Some(persisted.clone());
            let (release, held) = oneshot::channel();
            owner.pass.as_mut().unwrap().stage = PassStage::Verifying(Box::pin(async move {
                held.await.unwrap();
                output
            }));
            assert!(futures_util::poll!(Box::pin(drive_pass(&mut owner.pass))).is_pending());
            tokio::time::advance(Duration::from_secs(seconds)).await;
            assert_eq!(latched(&runtime), refused);
            release.send(()).unwrap();
            let output = drive_pass(&mut owner.pass).await;
            owner.on_stage(output);
            tokio::time::advance(Duration::from_secs(3)).await;
            assert_eq!(runtime.version_state(), persisted);
            assert!(
                owner
                    .state
                    .verifier
                    .retained_membership(EVIDENCE_NODE)
                    .is_some()
            );
            assert_eq!(
                owner.candidate_verifier().unwrap().version_state(),
                persisted
            );
            assert!(!owner.cancelled);
            assert!(!runtime.shared.cancellation.is_cancelled());
            if seconds < 25 {
                assert_eq!(latched(&runtime), MembershipReadiness::Ready);
                assert_eq!(runtime.snapshot().generation, 1);
                assert!(matches!(
                    answer.try_recv(),
                    Ok(ReconcileAnswer::Complete(Ok(_)))
                ));
            } else {
                assert_eq!(latched(&runtime), refused);
                assert_eq!(runtime.snapshot().generation, 0);
                assert!(runtime.snapshot().trust_expires_at.is_none());
                assert!(runtime.verified_peer_route_targets().is_empty());
                assert!(matches!(
                    answer.try_recv(),
                    Ok(ReconcileAnswer::ColdTimeout)
                ));
                // A fresh, independent supervisor pass still works.
                owner.conclude_pass(ready_over(
                    &verifier,
                    Instant::now() + Duration::from_secs(60),
                ));
                assert_eq!(latched(&runtime), MembershipReadiness::Ready);
                assert_eq!(runtime.snapshot().generation, 1);
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn cold_retry_cannot_start_a_fetch_after_its_deadline() {
        let runtime = dispatcher_test_runtime();
        let mut owner = MembershipOwner::new(&runtime.shared);
        let refused = MembershipReadiness::Unready(MembershipUnreadyReason::MembershipRejected);
        owner.state.readiness = refused.clone();
        owner.publish();
        let (reply, mut answer) = oneshot::channel();
        owner.on_command(Command::Reconcile(ReconcileRequest {
            until: Some(tokio::time::Instant::now()),
            reply,
        }));
        owner.pass.as_mut().unwrap().stage = PassStage::Fetching(Box::pin(async {
            panic!("expired bootstrap fetch was polled")
        }));
        let output = drive_pass(&mut owner.pass).await;
        owner.on_stage(output);
        assert!(matches!(
            answer.try_recv(),
            Ok(ReconcileAnswer::ColdTimeout)
        ));
        assert_eq!(latched(&runtime), refused);
        assert_eq!(runtime.snapshot().generation, 0);
        assert!(!owner.cancelled);
    }

    /// `Cancel` that arrives while a pass is in flight is final: the pass
    /// concludes `Ready` afterwards and the runtime stays cancelled.
    #[tokio::test]
    async fn a_pass_that_concludes_after_cancel_stays_cancelled() {
        let runtime = dispatcher_test_runtime();
        let mut owner = MembershipOwner::new(&runtime.shared);
        let (reply, mut answer) = oneshot::channel();
        owner.pass = Some(InFlightPass {
            stage: PassStage::Fetching(Box::pin(std::future::pending())),
            request: ReconcileRequest { until: None, reply },
        });
        let conclusion = ready_conclusion(&owner);

        let (cancelled, _) = oneshot::channel();
        owner.on_command(Command::Cancel { reply: cancelled });
        owner.conclude_pass(conclusion);

        assert!(matches!(
            answer.try_recv(),
            Ok(ReconcileAnswer::Complete(Err(
                MembershipRuntimeError::Cancelled
            )))
        ));
        assert_eq!(
            latched(&runtime),
            MembershipReadiness::Unready(MembershipUnreadyReason::Cancelled)
        );
        assert_eq!(runtime.snapshot().generation, 0);

        // No later pass starts either.
        let (reply, mut answer) = oneshot::channel();
        owner.on_command(Command::Reconcile(ReconcileRequest { until: None, reply }));
        assert!(owner.pass.is_none());
        assert!(matches!(
            answer.try_recv(),
            Ok(ReconcileAnswer::Complete(Err(
                MembershipRuntimeError::Cancelled
            )))
        ));

        // Control: the same conclusion without a cancel installs Ready.
        let control_runtime = dispatcher_test_runtime();
        let mut control = MembershipOwner::new(&control_runtime.shared);
        control.conclude_pass(ready_conclusion(&control));
        assert_eq!(latched(&control_runtime), MembershipReadiness::Ready);
    }

    /// M6-C276 (4): the identity switch applies trust expiry before it reads
    /// the readiness it approves from.  A `Ready` whose trust window has
    /// passed on the monotonic clock, which no reader has observed yet, must
    /// not approve a switch.
    #[tokio::test]
    async fn an_identity_switch_applies_trust_expiry_before_it_reads_readiness() {
        fn switch(owner: &mut MembershipOwner) -> (SwitchAnswer, bool) {
            let installed = Arc::new(AtomicBool::new(false));
            let install: InstallIdentity = {
                let installed = Arc::clone(&installed);
                Box::new(move || {
                    installed.store(true, Ordering::Release);
                    true
                })
            };
            let answer = owner.switch_local_serving_spki(SUCCESSOR_SPKI.to_owned(), install);
            (answer, installed.load(Ordering::Acquire))
        }

        // Control: inside the window the same evidence approves the switch.
        let (runtime, verifier) = evidence_runtime();
        let mut owner = MembershipOwner::new(&runtime.shared);
        owner.conclude_pass(ready_over(
            &verifier,
            Instant::now() + Duration::from_secs(20),
        ));
        let (answer, installed) = switch(&mut owner);
        assert!(matches!(answer, SwitchAnswer::Installed));
        assert!(installed);
        assert_eq!(
            runtime.local_serving_spki().as_deref(),
            Some(SUCCESSOR_SPKI)
        );

        // The window has passed on the monotonic clock only: every
        // wall-clock check the approval makes still passes.
        let (runtime, verifier) = evidence_runtime();
        let mut owner = MembershipOwner::new(&runtime.shared);
        owner.conclude_pass(ready_over(&verifier, Instant::now()));
        assert_eq!(latched(&runtime), MembershipReadiness::Ready);
        let (answer, installed) = switch(&mut owner);
        assert!(
            matches!(
                answer,
                SwitchAnswer::NotApproved(LocalKeyApproval::NotReady)
            ),
            "the switch was approved from a Ready whose trust window had passed"
        );
        assert!(!installed, "the identity was installed after trust expired");
        assert_eq!(runtime.local_serving_spki().as_deref(), Some(SERVED_SPKI));
        assert_eq!(
            latched(&runtime),
            MembershipReadiness::Unready(MembershipUnreadyReason::CheckpointExpired)
        );

        // M8-C65 is unchanged: a later pass's `MissingLocalKey` still
        // approves the successor after that older window has passed.
        let (runtime, verifier) = evidence_runtime();
        let mut owner = MembershipOwner::new(&runtime.shared);
        owner.conclude_pass(ready_over(&verifier, Instant::now()));
        owner.conclude_pass(missing_local_key_over(&verifier));
        let (answer, installed) = switch(&mut owner);
        assert!(matches!(answer, SwitchAnswer::Installed));
        assert!(installed);
    }

    /// M6-C276 (2): a pass that persisted a fence and then failed before it
    /// had a candidate leaves the live verifier below the durable store.  The
    /// fences in force, and the verifier the next pass verifies against, must
    /// not be below the store.
    #[tokio::test]
    async fn a_failed_pass_never_leaves_the_fences_below_the_durable_store() {
        let runtime = dispatcher_test_runtime();
        let mut owner = MembershipOwner::new(&runtime.shared);
        assert_eq!(runtime.version_state().checkpoint_version, None);

        let mut persisted = runtime.version_state();
        persisted.checkpoint_version = Some(7);
        persisted.node_versions.insert("relay-b".to_owned(), 4);
        owner.conclude_pass(PassOutput {
            conclusion: PassConclusion::Failed(MembershipRuntimeError::Source(
                MembershipSourceError::Catalog,
            )),
            notes: PassNotes {
                last_persisted: Some(persisted.clone()),
                local_gap: None,
                publisher_outage: false,
            },
        });
        assert_eq!(
            latched(&runtime),
            MembershipReadiness::Unready(MembershipUnreadyReason::CatalogUnavailable)
        );
        assert_eq!(
            runtime.version_state(),
            persisted,
            "the fences in force are below what the failed pass persisted"
        );
        assert_eq!(
            owner
                .candidate_verifier()
                .expect("the durable fences apply")
                .version_state(),
            persisted,
            "the next pass would verify below what the failed pass persisted"
        );
        // The live verifier keeps its evidence: only the fences move.
        assert_eq!(
            owner.state.verifier.version_state().checkpoint_version,
            None
        );

        // A fence is the higher of the two, in both directions.
        let mut higher = persisted.clone();
        higher.checkpoint_version = Some(9);
        higher.node_versions.insert("relay-b".to_owned(), 2);
        higher.node_versions.insert("relay-c".to_owned(), 1);
        let merged = fences_in_force(higher, Some(&persisted));
        assert_eq!(merged.checkpoint_version, Some(9));
        assert_eq!(merged.node_versions.get("relay-b"), Some(&4));
        assert_eq!(merged.node_versions.get("relay-c"), Some(&1));
    }

    /// A fence restored while a pass is in flight is applied after the pass
    /// installs its verifier, so the published fence never goes down.
    #[tokio::test]
    async fn a_fence_restored_during_a_pass_survives_the_pass() {
        let runtime = dispatcher_test_runtime();
        let mut owner = MembershipOwner::new(&runtime.shared);
        let (reply, _answer) = oneshot::channel();
        owner.pass = Some(InFlightPass {
            stage: PassStage::Fetching(Box::pin(std::future::pending())),
            request: ReconcileRequest { until: None, reply },
        });
        // The pass verifies against the verifier as it is before the restore.
        let conclusion = ready_conclusion(&owner);

        let mut fences = runtime.version_state();
        fences.checkpoint_version = Some(9);
        let (reply, mut restored) = oneshot::channel();
        owner.on_command(Command::RestoreVersionState {
            version_state: fences,
            reply,
        });
        assert!(
            restored.try_recv().is_err(),
            "the restore was answered while a pass could still overwrite it"
        );

        owner.conclude_pass(conclusion);
        assert!(matches!(restored.try_recv(), Ok(Ok(()))));
        assert_eq!(latched(&runtime), MembershipReadiness::Ready);
        assert_eq!(
            runtime.version_state().checkpoint_version,
            Some(9),
            "the pass installed its verifier over the restored fence"
        );
    }

    #[test]
    fn admission_cancellation_keeps_first_invalidation_reason() {
        let token = CancellationToken::new();
        let edge = AdmissionEdge::live(token.clone());
        let cancellation = PeerAdmissionCancellation {
            edge: edge.clone(),
            expires_at: None,
        };
        assert!(edge.latch(PeerInvalidationReason::TrustExpired));
        assert!(!edge.latch(PeerInvalidationReason::MembershipChanged));
        token.cancel();
        assert_eq!(
            cancellation.reason(),
            Some(PeerInvalidationReason::TrustExpired)
        );
    }

    #[test]
    fn verified_evidence_transition_table() {
        let at =
            |seconds: i64| DateTime::from_timestamp(1_800_000_000 + seconds, 0).expect("instant");
        let checkpoint = |version| VerifiedCheckpoint {
            version,
            expires_at: at(60),
            verified_at: at(0),
        };
        let trust = |seconds| TrustWindow {
            expires_at: at(seconds),
            deadline: Instant::now() + Duration::from_secs(60),
        };
        let first = trust(30);
        let unverified = VerifiedEvidence::Unverified;
        assert_eq!((unverified.checkpoint(), unverified.trust()), (None, None));

        // An unready pass records its checkpoint and no trust window.
        let checkpointed = unverified.checkpoint_verified(checkpoint(1));
        assert_eq!(checkpointed, VerifiedEvidence::Checkpoint(checkpoint(1)));
        assert_eq!(
            checkpointed.checkpoint_verified(checkpoint(2)),
            VerifiedEvidence::Checkpoint(checkpoint(2))
        );
        assert_eq!(checkpointed.trust(), None);

        // A ready pass records both, from every state.
        let trusted = VerifiedEvidence::Trusted {
            checkpoint: checkpoint(3),
            trust: first,
        };
        assert_eq!(unverified.ready(checkpoint(3), first), trusted);
        assert_eq!(checkpointed.ready(checkpoint(3), first), trusted);
        let second = trust(45);
        assert_eq!(
            trusted.ready(checkpoint(4), second),
            VerifiedEvidence::Trusted {
                checkpoint: checkpoint(4),
                trust: second,
            }
        );

        // A later unready pass replaces the checkpoint and keeps the window;
        // nothing returns to a state without one.
        let stale = trusted.checkpoint_verified(checkpoint(5));
        assert_eq!(
            stale,
            VerifiedEvidence::Trusted {
                checkpoint: checkpoint(5),
                trust: first,
            }
        );
        assert_eq!(stale.checkpoint(), Some(checkpoint(5)));
        assert_eq!(stale.trust(), Some(first));
    }

    #[test]
    fn admission_edge_transition_table() {
        use AdmissionEdgeState::{Cancelled, Invalidating, Live};
        use PeerInvalidationReason::{MembershipChanged, TrustExpired};
        // The reason conversion is one-to-one, and unclassified is its own
        // code.
        assert_eq!(PeerInvalidationReason::decode(UNCLASSIFIED_REASON), None);
        assert_eq!(PeerInvalidationReason::encode(None), UNCLASSIFIED_REASON);
        assert_eq!(PeerInvalidationReason::decode(u8::MAX), None);
        for reason in PeerInvalidationReason::ALL {
            let code = PeerInvalidationReason::encode(Some(reason));
            assert_ne!(code, UNCLASSIFIED_REASON);
            assert_eq!(PeerInvalidationReason::decode(code), Some(reason));
        }

        // Live -> Cancelled(reason), through Invalidating.
        let edge = AdmissionEdge::live(CancellationToken::new());
        assert_eq!(edge.state(), Live);
        assert!(edge.latch(TrustExpired));
        assert_eq!(edge.state(), Invalidating(TrustExpired));
        assert_eq!(edge.invalidate(TrustExpired), Cancelled(Some(TrustExpired)));
        // Cancelled is terminal: no later reason or close changes it.
        assert_eq!(
            edge.invalidate(MembershipChanged),
            Cancelled(Some(TrustExpired))
        );
        assert_eq!(edge.close(), Cancelled(Some(TrustExpired)));

        // Invalidating keeps its first reason when a second dispatch wins
        // the cancel.
        let edge = AdmissionEdge::live(CancellationToken::new());
        assert!(edge.latch(TrustExpired));
        assert!(!edge.latch(MembershipChanged));
        assert_eq!(
            edge.invalidate(MembershipChanged),
            Cancelled(Some(TrustExpired))
        );

        // Live -> Cancelled(None) by close or by the bare token; a reason
        // dispatched afterwards is latched but the edge stays cancelled.
        let edge = AdmissionEdge::live(CancellationToken::new());
        assert_eq!(edge.close(), Cancelled(None));
        let token = CancellationToken::new();
        let edge = AdmissionEdge::live(token.clone());
        token.cancel();
        assert_eq!(edge.state(), Cancelled(None));
        assert_eq!(
            edge.invalidate(MembershipChanged),
            Cancelled(Some(MembershipChanged))
        );

        // Clones share one edge.
        let edge = AdmissionEdge::live(CancellationToken::new());
        let cancellation = PeerAdmissionCancellation {
            edge: edge.clone(),
            expires_at: None,
        };
        edge.invalidate(MembershipChanged);
        assert_eq!(cancellation.state(), Cancelled(Some(MembershipChanged)));
    }

    #[test]
    fn trust_expired_uses_typed_reason_or_passed_admission_deadline_only() {
        // No deadline and no invalidation: nothing is expired.
        let fresh = PeerAdmissionCancellation::from_token(CancellationToken::new());
        assert!(!fresh.trust_expired());
        assert_eq!(fresh.expires_at(), None);

        // A future monotonic deadline is not expiry, and neither is an
        // unclassified cancellation (for example a closed connection).
        let future = PeerAdmissionCancellation::from_token_with_deadline(
            CancellationToken::new(),
            Instant::now() + Duration::from_secs(60),
        );
        assert!(!future.trust_expired());
        future.token().cancel();
        assert!(!future.trust_expired());

        // A passed deadline is positive evidence even before the dispatcher
        // cancels the edge.
        let passed = PeerAdmissionCancellation::from_token_with_deadline(
            CancellationToken::new(),
            Instant::now() - Duration::from_millis(1),
        );
        assert!(!passed.is_cancelled());
        assert!(passed.trust_expired());

        // The dispatcher's typed trust-expiry reason counts without a
        // deadline, while a different explicit reason is never reinterpreted
        // as expiry even after the deadline has passed.
        let typed = PeerAdmissionCancellation::from_token(CancellationToken::new())
            .with_reason_for_test(PeerInvalidationReason::TrustExpired);
        assert!(typed.trust_expired());
        let revoked_after_deadline = PeerAdmissionCancellation::from_token_with_deadline(
            CancellationToken::new(),
            Instant::now() - Duration::from_millis(1),
        )
        .with_reason_for_test(PeerInvalidationReason::MembershipRevoked);
        revoked_after_deadline.token().cancel();
        assert!(!revoked_after_deadline.trust_expired());
    }

    #[test]
    fn response_is_bounded() {
        assert_eq!(
            CheckpointResponse::new(vec![0; MAX_CHECKPOINT_BYTES + 1]),
            Err(CheckpointAuthorityError::BodyTooLarge)
        );
        let response = CheckpointResponse::new(vec![0xff, 0x00]).expect("bounded response");
        let debug = format!("{response:?}");
        assert!(!debug.contains("ff"));
    }

    #[test]
    fn membership_source_is_bounded_to_authorized_nodes() {
        let records = (0..=MAX_MEMBERSHIP_RECORDS)
            .map(|version| CatalogMembershipRecord {
                version: u64::try_from(version).expect("bounded test index") + 1,
                bytes: vec![1],
            })
            .collect();
        assert!(matches!(
            StaticMembershipSource::new(records),
            Err(MembershipSourceError::TooManyRecords)
        ));
    }

    #[tokio::test]
    async fn catalog_membership_source_reads_the_full_directory() {
        let catalog = Arc::new(tunnel_catalog::MemoryCatalog::new());
        let records = (0..3)
            .map(|index| CatalogMembershipRecord {
                version: index + 1,
                bytes: format!(r#"{{"node_id":"relay-{index}"}}"#).into_bytes(),
            })
            .collect::<Vec<_>>();
        catalog
            .set_signed_memberships(records.clone())
            .await
            .expect("bounded membership directory");
        let source = CatalogMembershipSource::new(catalog);
        assert_eq!(
            source
                .read_signed_memberships()
                .await
                .expect("catalog read"),
            records
        );
    }

    #[test]
    fn redacted_snapshot_does_not_serialize_signed_bytes_or_endpoint() {
        let snapshot = MembershipSnapshot {
            readiness: MembershipReadiness::Starting,
            generation: 1,
            checkpoint_version: Some(1),
            checkpoint_expires_at: None,
            trust_expires_at: None,
            trust_deadline_ms: None,
            last_verified_at: None,
            membership_count: 0,
            active_peer_count: 0,
            memberships: Vec::new(),
        };
        let encoded = serde_json::to_string(&snapshot).expect("snapshot JSON");
        assert!(!encoded.contains("signed"));
        assert!(!encoded.contains("endpoint"));
    }
}
