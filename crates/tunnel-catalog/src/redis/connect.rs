//! Redis connection setup, TLS options, deployment incarnation activation,
//! Redis run binding, and restart continuity.

use super::CatalogResources;

use std::{
    sync::{Arc, atomic::AtomicUsize},
    time::Duration,
};

use redis::{IntoConnectionInfo, aio::MultiplexedConnection};
use uuid::Uuid;

use super::{
    AUTHORIZATION_CONNECTIONS, AuthorityLane, CONTINUITY_MISMATCH, Connector,
    DEFAULT_MAX_LIST_ITEMS, LANE_CONNECTIONS, LaneGroup, MAINTENANCE_CONNECTIONS,
    MAX_IDENTIFIER_BYTES, MAX_REDIS_TLS_PEM_BYTES, MAX_SEED_SCAN_KEYS, NAMESPACE_UNBOUND,
    OWNER_CONNECTIONS, PERSISTENCE_UNSOUND, REDIS_CONNECT_TIMEOUT, REDIS_OPERATION_TIMEOUT,
    RUN_BINDING_CHANGED, RebindScope, RedisCatalog, RedisClusterConfig,
    RedisClusterNamespaceConfig, RedisTransportDiagnostics, RestartWitness,
    SCRIPT_ACTIVATE_FIRST_INCARNATION, SCRIPT_ACTIVATE_INCARNATION, SCRIPT_ADVANCE_CONTINUITY,
    SCRIPT_CLEAR_CONTINUITY, SCRIPT_ENSURE_INCARNATION, SCRIPT_OPERATOR_REBIND_RUN, bound_run_id,
    cluster_routing::{ClusterConnector, ClusterRoutingConfig},
    lane, redis_partition_prefix, renewals, validate_identifier, validate_redis_namespace,
};
use crate::{
    CatalogError,
    error::{
        CatalogConnectionError, CatalogConnectionFailure, CatalogConnectionLane,
        CatalogConnectionStage,
    },
};

/// Outcome of [`RedisCatalog::rebind_restarted_redis_run`] (M6-C65).  Run
/// ids are Redis's own random server identifiers, not secrets.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RedisRunRebind {
    /// The namespace was already bound to this Redis run; nothing changed.
    AlreadyCurrent { run_id: String },
    /// The binding moved from `previous_run_id` to `run_id`.
    Rebound {
        previous_run_id: String,
        run_id: String,
    },
}

/// Which lanes `redis-transport` carries in place of redis-rs.
///
/// The lane for everything else stays with redis-rs: it runs transactions,
/// which a shared connection of the transport refuses.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RedisTransport {
    #[default]
    Off,
    /// Renewals of owners and checks of devices.
    Maintenance,
    /// Those, and the lanes that authorize.
    Authorization,
}

/// Explicit TLS material for a Redis authority connection.
///
/// The relay's low-level catalog API normally uses the system/webpki trust
/// roots for `rediss://`.  Tests and deployments with a private Redis CA can
/// pass a bounded PEM trust bundle here.  Client certificate and key material
/// must be supplied together; private bytes are never included in `Debug`.
#[derive(Clone, Default)]
pub struct RedisTlsOptions {
    pub root_cert_pem: Option<Vec<u8>>,
    pub client_cert_pem: Option<Vec<u8>>,
    pub client_key_pem: Option<Vec<u8>>,
}

impl std::fmt::Debug for RedisTlsOptions {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RedisTlsOptions")
            .field("has_root_cert", &self.root_cert_pem.is_some())
            .field("has_client_identity", &self.client_cert_pem.is_some())
            .finish()
    }
}

impl RedisTlsOptions {
    pub fn with_root_cert_pem(root_cert_pem: impl Into<Vec<u8>>) -> Self {
        Self {
            root_cert_pem: Some(root_cert_pem.into()),
            ..Self::default()
        }
    }

    pub fn with_client_identity_pem(
        mut self,
        client_cert_pem: impl Into<Vec<u8>>,
        client_key_pem: impl Into<Vec<u8>>,
    ) -> Self {
        self.client_cert_pem = Some(client_cert_pem.into());
        self.client_key_pem = Some(client_key_pem.into());
        self
    }

    pub(super) fn into_redis_certificates(self) -> Result<redis::TlsCertificates, CatalogError> {
        if self
            .root_cert_pem
            .as_ref()
            .is_some_and(|pem| pem.is_empty() || pem.len() > MAX_REDIS_TLS_PEM_BYTES)
        {
            return Err(CatalogError::InvalidInput(
                "Redis TLS root certificate PEM must be 1..=1048576 bytes",
            ));
        }
        if self
            .client_cert_pem
            .as_ref()
            .is_some_and(|pem| pem.is_empty() || pem.len() > MAX_REDIS_TLS_PEM_BYTES)
        {
            return Err(CatalogError::InvalidInput(
                "Redis TLS client certificate PEM must be 1..=1048576 bytes",
            ));
        }
        if self
            .client_key_pem
            .as_ref()
            .is_some_and(|pem| pem.is_empty() || pem.len() > MAX_REDIS_TLS_PEM_BYTES)
        {
            return Err(CatalogError::InvalidInput(
                "Redis TLS client key PEM must be 1..=1048576 bytes",
            ));
        }
        let client_tls = match (self.client_cert_pem, self.client_key_pem) {
            (Some(client_cert), Some(client_key)) => Some(redis::ClientTlsConfig {
                client_cert,
                client_key,
            }),
            (None, None) => None,
            _ => {
                return Err(CatalogError::InvalidInput(
                    "Redis TLS client certificate and key must be supplied together",
                ));
            }
        };
        Ok(redis::TlsCertificates {
            client_tls,
            root_cert: self.root_cert_pem,
        })
    }
}

impl RedisCatalog {
    /// Open a TLS connection to the caller-selected primary for a new,
    /// hash-tagged catalog partition. This only connects and configures the
    /// local incarnation; it performs no Redis writes. The caller must check
    /// its topology and then explicitly call
    /// [`Self::activate_first_deployment_incarnation`].
    ///
    /// Every key in this catalog uses the exact prefix
    /// `tunnel-catalog:{<namespace>}:`, placing multi-key Lua operations in
    /// one Redis Cluster slot. This constructor does not discover primaries,
    /// follow redirects, or promote a replica. If the selected primary does
    /// not own the partition slot, Redis refuses the first keyed operation.
    pub async fn connect_partition_for_first_activation(
        redis_url: &str,
        namespace: &str,
        deployment_incarnation: &str,
        tls: RedisTlsOptions,
    ) -> Result<Self, CatalogError> {
        let mut catalog = Self::connect_inner(redis_url, namespace, Some(tls))
            .await
            .map_err(CatalogConnectionError::into_catalog_error)?;
        catalog.prefix = redis_partition_prefix(namespace)?.into();
        catalog.configure_deployment_incarnation(deployment_incarnation)?;
        Ok(catalog)
    }

    /// Reconnect to an existing partition through the caller-selected TLS
    /// primary. The new catalog is returned only after the configured
    /// incarnation and the primary's run ID match the partition's authority
    /// metadata. Construct it before replacing a live catalog; commands that
    /// lost their reply on the old catalog are never replayed.
    ///
    /// Repeating this call against a different primary is not failover
    /// authorization. A changed run ID, missing authority, or a node that
    /// does not own the key slot fails closed. An approved primary promotion
    /// still requires the existing explicit recovery workflow.
    pub async fn connect_partition(
        redis_url: &str,
        namespace: &str,
        deployment_incarnation: &str,
        tls: RedisTlsOptions,
    ) -> Result<Self, CatalogError> {
        let catalog = Self::connect_partition_for_first_activation(
            redis_url,
            namespace,
            deployment_incarnation,
            tls,
        )
        .await?;
        catalog.ensure_active_incarnation().await?;
        Ok(catalog)
    }

    /// Explicit spelling of [`Self::connect_partition`] for reconnect paths.
    /// Open this replacement catalog through the caller-selected primary,
    /// then swap it into service only after the active incarnation check
    /// succeeds. No state from the failed connection is replayed.
    pub async fn reconnect_partition(
        redis_url: &str,
        namespace: &str,
        deployment_incarnation: &str,
        tls: RedisTlsOptions,
    ) -> Result<Self, CatalogError> {
        Self::connect_partition(redis_url, namespace, deployment_incarnation, tls).await
    }

    /// Connect to a partition for an externally approved recovery transition.
    /// The method performs no Redis writes and leaves activation to the
    /// caller's reviewed recovery sequence.
    pub async fn connect_partition_for_recovery(
        redis_url: &str,
        namespace: &str,
        deployment_incarnation: &str,
        tls: RedisTlsOptions,
    ) -> Result<Self, CatalogError> {
        Self::connect_partition_for_first_activation(
            redis_url,
            namespace,
            deployment_incarnation,
            tls,
        )
        .await
    }

    /// Connect to one explicitly selected Redis primary and namespace.
    /// `namespace` is durable identity state and must not be changed when a
    /// deployment incarnation changes after an uncertain Redis restore.
    pub async fn connect(redis_url: &str, namespace: &str) -> Result<Self, CatalogError> {
        Self::connect_staged(redis_url, namespace)
            .await
            .map_err(CatalogConnectionError::into_catalog_error)
    }

    /// [`Self::connect`] keeping the bounded stage, lane and failure class
    /// for operator diagnostics.
    pub async fn connect_staged(
        redis_url: &str,
        namespace: &str,
    ) -> Result<Self, CatalogConnectionError> {
        Self::connect_inner(redis_url, namespace, None).await
    }

    /// Connect to Redis over verified TLS with an explicit trust bundle and,
    /// optionally, a client certificate/key pair. The URL must use the
    /// `rediss://` scheme; the TLS handshake and the first PING/INFO exchange
    /// complete before this returns.
    pub async fn connect_with_tls(
        redis_url: &str,
        namespace: &str,
        tls: RedisTlsOptions,
    ) -> Result<Self, CatalogError> {
        Self::connect_with_tls_staged(redis_url, namespace, tls)
            .await
            .map_err(CatalogConnectionError::into_catalog_error)
    }

    /// [`Self::connect_with_tls`] keeping the bounded stage, lane and failure
    /// class for operator diagnostics.
    pub async fn connect_with_tls_staged(
        redis_url: &str,
        namespace: &str,
        tls: RedisTlsOptions,
    ) -> Result<Self, CatalogConnectionError> {
        Self::connect_inner(redis_url, namespace, Some(tls)).await
    }

    /// Open exactly one configured Redis Cluster partition and its bounded
    /// primary lanes, without activating the deployment incarnation.
    ///
    /// The caller must select this partition before serving requests, then
    /// call [`Self::configure_deployment_incarnation`] followed by the usual
    /// authority check or explicit first activation/recovery. Cluster mode
    /// requires a verified `rediss://` seed, DB 0, AUTH credentials, and an
    /// exact allowlist that contains the seed and every discovered primary
    /// hostname. Every discovered primary connection reuses the seed's AUTH
    /// settings and TLS trust. Each later lane reconnect performs bounded
    /// fresh discovery. MOVED/ASK fails the current command and is never
    /// followed or replayed.
    pub async fn connect_cluster_staged(
        redis_url: &str,
        namespace: &str,
        tls: Option<RedisTlsOptions>,
        cluster: &RedisClusterConfig,
    ) -> Result<Self, CatalogConnectionError> {
        Self::connect_inner_with_cluster(
            redis_url,
            namespace,
            tls,
            Some(ClusterRoutingConfig::Partition(cluster.clone())),
        )
        .await
    }

    /// Open Redis Cluster using the existing `tunnel-catalog:{namespace}:`
    /// key layout. Unlike [`Self::connect_cluster_staged`], this profile does
    /// not add a partition name to the hash tag, so it can serve a catalog
    /// that was provisioned before Cluster support. The namespace itself
    /// selects the slot and all catalog scripts still execute on that one
    /// primary. The caller must configure and verify or explicitly activate
    /// the deployment incarnation before serving requests.
    pub async fn connect_cluster_namespace_staged(
        redis_url: &str,
        namespace: &str,
        tls: Option<RedisTlsOptions>,
        cluster: &RedisClusterNamespaceConfig,
    ) -> Result<Self, CatalogConnectionError> {
        Self::connect_inner_with_cluster(
            redis_url,
            namespace,
            tls,
            Some(ClusterRoutingConfig::Namespace(cluster.clone())),
        )
        .await
    }

    async fn connect_inner(
        redis_url: &str,
        namespace: &str,
        tls: Option<RedisTlsOptions>,
    ) -> Result<Self, CatalogConnectionError> {
        Self::connect_inner_with_cluster(redis_url, namespace, tls, None).await
    }

    async fn connect_inner_with_cluster(
        redis_url: &str,
        namespace: &str,
        tls: Option<RedisTlsOptions>,
        cluster: Option<ClusterRoutingConfig>,
    ) -> Result<Self, CatalogConnectionError> {
        validate_redis_namespace(namespace).map_err(|error| {
            catalog_connection_error(CatalogConnectionStage::AuthorityProfile, error)
        })?;
        if let Some(cluster) = &cluster {
            cluster.validate().map_err(|error| {
                catalog_connection_error(CatalogConnectionStage::AuthorityProfile, error)
                    .with_failure(CatalogConnectionFailure::Config)
            })?;
        }
        if redis_url.trim().is_empty() {
            return Err(catalog_connection_error(
                CatalogConnectionStage::ConnectionEstablishment,
                CatalogError::InvalidInput("redis URL"),
            ));
        }
        // A failure here is told where it matters: to redis-rs first, which
        // reads the same, and to whoever asks for the transport.
        let transport = if cluster.is_some() {
            Err(CatalogError::InvalidInput(
                "redis-transport is unavailable in Redis Cluster mode",
            ))
        } else {
            tls.clone()
                .map(RedisTlsOptions::into_redis_certificates)
                .transpose()
                .and_then(|files| Connector::transport(redis_url, files.as_ref()))
        };
        let client = build_catalog_client(redis_url, tls.clone())?;
        let cluster_router = if let Some(cluster) = cluster {
            let certificates = tls
                .map(RedisTlsOptions::into_redis_certificates)
                .transpose()
                .map_err(|error| {
                    catalog_connection_error(CatalogConnectionStage::TlsSetup, error)
                })?;
            Some(Arc::new(ClusterConnector::new(
                redis_url,
                client.clone(),
                certificates,
                cluster,
                namespace,
            )?))
        } else {
            None
        };
        let connector = match &cluster_router {
            Some(router) => Connector::cluster(Arc::clone(router)),
            None => Connector::redis_rs(client.clone(), connection_config(REDIS_CONNECT_TIMEOUT)),
        };
        let (connection, redis_run_id) = connector.open().await?;
        let lane_group = Arc::new(LaneGroup::for_cluster_slot(
            cluster_router.as_ref().map(|router| router.slot()),
        ));
        // Lanes are numbered 1..=LANE_CONNECTIONS in opening order so a
        // failure after the primary connection names the lane that failed.
        let open_lanes = async |first: usize,
                                count: usize|
               -> Result<Vec<AuthorityLane>, CatalogConnectionError> {
            let mut lanes = Vec::with_capacity(count);
            for offset in 0..count {
                let lane_number = CatalogConnectionLane {
                    index: u8::try_from(first + offset).unwrap_or(u8::MAX),
                    total: u8::try_from(LANE_CONNECTIONS).unwrap_or(u8::MAX),
                };
                let (lane_connection, lane_run_id) = connector
                    .open()
                    .await
                    .map_err(|error| error.with_lane(lane_number))?;
                if lane_run_id != redis_run_id {
                    return Err(catalog_connection_error(
                        CatalogConnectionStage::PrimaryIdentity,
                        CatalogError::Conflict(lane::RUN_ID_CONFLICT),
                    )
                    .with_failure(CatalogConnectionFailure::RunIdConflict)
                    .with_lane(lane_number));
                }
                lanes.push(AuthorityLane::new(
                    connector.clone(),
                    lane_connection,
                    redis_run_id.clone(),
                    Arc::clone(&lane_group),
                ));
            }
            Ok(lanes)
        };
        let authorization_connections = open_lanes(1, AUTHORIZATION_CONNECTIONS).await?;
        let maintenance_connections =
            open_lanes(1 + AUTHORIZATION_CONNECTIONS, MAINTENANCE_CONNECTIONS).await?;
        let maintenance_connections = Arc::new(maintenance_connections);
        let first_owner = 1 + AUTHORIZATION_CONNECTIONS + MAINTENANCE_CONNECTIONS;
        let owner_connections = open_lanes(first_owner, OWNER_CONNECTIONS).await?;
        let maintenance_next = Arc::new(AtomicUsize::new(0));
        let renewals = renewals::Renewals::start(
            Arc::clone(&maintenance_connections),
            Arc::clone(&maintenance_next),
        );
        let connection_group = Arc::clone(&lane_group);
        let connection = Arc::new(AuthorityLane::new(
            connector.clone(),
            connection,
            redis_run_id,
            lane_group,
        ));
        let prefix = cluster_router
            .as_ref()
            .map_or_else(
                || format!("tunnel-catalog:{namespace}:"),
                |router| router.key_prefix(namespace),
            )
            .into();
        let shared = Arc::new(CatalogResources {
            client,
            connector,
            cluster_router: cluster_router.clone(),
            transport,
            connection,
            authorization_connections: Arc::new(authorization_connections),
            authorization_next: Arc::new(AtomicUsize::new(0)),
            maintenance_connections,
            maintenance_next,
            owner_connections: Arc::new(owner_connections),
            renewals,
            namespace: namespace.to_owned(),
            recovery_scope: cluster_router.as_ref().map_or_else(
                || namespace.to_owned(),
                |router| router.recovery_scope(namespace),
            ),
            lane_group: connection_group,
        });
        Ok(Self {
            shared,
            prefix,
            deployment_incarnation: None,
            peer_lease_scope: None,
            max_list_items: DEFAULT_MAX_LIST_ITEMS,
            fleet_recovery: false,
            unpublished_group_index: false,
        })
    }

    /// Change what carries the lanes of this catalog and all its clones, now
    /// and for every later connection.
    ///
    /// Each lane opens a connection beside its own, checks it as at a start
    /// and then changes over.  Commands under way end where they began, and
    /// no caller fails for it.  A lane whose new connection isn't good keeps
    /// what it has.  The others change all the same, and the first failure
    /// is returned.
    pub async fn use_transport(&self, which: RedisTransport) -> Result<(), CatalogError> {
        let mut result = Ok(());
        for (lanes, over) in [
            (
                &self.shared.maintenance_connections,
                which != RedisTransport::Off,
            ),
            (
                &self.shared.authorization_connections,
                which == RedisTransport::Authorization,
            ),
        ] {
            let connector = if over {
                self.shared.transport.clone()?
            } else {
                self.shared.connector.clone()
            };
            for lane in lanes.iter() {
                let changed = lane.change(connector.clone()).await;
                result = result.and(changed);
            }
        }
        result
    }

    /// How many times a lane of this catalog went back to redis-rs by itself,
    /// because an answer could not be read.  It stays there until
    /// [`Self::use_transport`] is called again.
    #[must_use]
    pub fn lanes_gone_back(&self) -> tokio::sync::watch::Receiver<u64> {
        self.shared.lane_group.went_back()
    }

    /// Snapshot bounded queue and lane-recovery state for authorization and
    /// maintenance connections. Reading it never waits for a Redis command
    /// or lane owner. The six fixed entries contain no Redis keys, endpoints,
    /// credentials, payloads, or request identifiers.
    #[must_use]
    pub fn transport_diagnostics(&self) -> RedisTransportDiagnostics {
        RedisTransportDiagnostics {
            maintenance: std::array::from_fn(|index| {
                self.shared.maintenance_connections[index].diagnostics()
            }),
            authorization: std::array::from_fn(|index| {
                self.shared.authorization_connections[index].diagnostics()
            }),
            returned_to_redis_rs: self.shared.lane_group.returned_to_redis_rs(),
        }
    }

    /// Connect with the operator-provisioned incarnation used for owner
    /// fencing. A different persisted incarnation or Redis server run is
    /// rejected; recovery uses `connect_for_recovery` instead.
    pub async fn connect_with_deployment_incarnation(
        redis_url: &str,
        namespace: &str,
        deployment_incarnation: &str,
    ) -> Result<Self, CatalogError> {
        Self::connect_with_deployment_incarnation_staged(
            redis_url,
            namespace,
            deployment_incarnation,
        )
        .await
        .map_err(CatalogConnectionError::into_catalog_error)
    }

    /// Staged startup connection used by the relay's bounded diagnostics.
    /// Existing callers should use [`Self::connect_with_deployment_incarnation`]
    /// when they only need the catalog error classification.
    pub async fn connect_with_deployment_incarnation_staged(
        redis_url: &str,
        namespace: &str,
        deployment_incarnation: &str,
    ) -> Result<Self, CatalogConnectionError> {
        let mut catalog = Self::connect_inner(redis_url, namespace, None).await?;
        catalog
            .configure_deployment_incarnation(deployment_incarnation)
            .map_err(|error| {
                catalog_connection_error(CatalogConnectionStage::AuthorityProfile, error)
            })?;
        catalog.verify_authority_staged().await?;
        Ok(catalog)
    }

    /// Verify that the configured incarnation is already active on this
    /// exact authority. Call after configuring a staged cluster catalog for
    /// serving or administration. Only first activation and approval-gated
    /// recovery may start with a different or unbound authority.
    pub async fn verify_authority_staged(&self) -> Result<(), CatalogConnectionError> {
        self.ensure_active_incarnation_classified()
            .await
            .map_err(|(error, failure)| {
                let error =
                    catalog_connection_error(CatalogConnectionStage::AuthorityIdentity, error);
                match failure {
                    Some(failure) => error.with_failure(failure),
                    None => error,
                }
            })
    }

    /// TLS-configured variant of [`Self::connect_with_deployment_incarnation`].
    pub async fn connect_with_tls_and_deployment_incarnation(
        redis_url: &str,
        namespace: &str,
        deployment_incarnation: &str,
        tls: RedisTlsOptions,
    ) -> Result<Self, CatalogError> {
        Self::connect_with_tls_and_deployment_incarnation_staged(
            redis_url,
            namespace,
            deployment_incarnation,
            tls,
        )
        .await
        .map_err(CatalogConnectionError::into_catalog_error)
    }

    /// TLS-configured staged startup connection used by the relay's bounded
    /// diagnostics. Existing callers should use
    /// [`Self::connect_with_tls_and_deployment_incarnation`] when they only
    /// need the catalog error classification.
    pub async fn connect_with_tls_and_deployment_incarnation_staged(
        redis_url: &str,
        namespace: &str,
        deployment_incarnation: &str,
        tls: RedisTlsOptions,
    ) -> Result<Self, CatalogConnectionError> {
        let mut catalog = Self::connect_inner(redis_url, namespace, Some(tls)).await?;
        catalog
            .configure_deployment_incarnation(deployment_incarnation)
            .map_err(|error| {
                catalog_connection_error(CatalogConnectionStage::AuthorityProfile, error)
            })?;
        catalog.verify_authority_staged().await?;
        Ok(catalog)
    }

    /// Connect for an operator-controlled recovery transition. This leaves
    /// the configured incarnation inactive until the caller has reviewed
    /// quiescence and invokes `activate_deployment_incarnation` explicitly.
    pub async fn connect_for_recovery(
        redis_url: &str,
        namespace: &str,
        deployment_incarnation: &str,
    ) -> Result<Self, CatalogError> {
        Self::connect_for_recovery_staged(redis_url, namespace, deployment_incarnation)
            .await
            .map_err(CatalogConnectionError::into_catalog_error)
    }

    /// [`Self::connect_for_recovery`] keeping the bounded stage, lane and
    /// failure class for operator diagnostics.
    pub async fn connect_for_recovery_staged(
        redis_url: &str,
        namespace: &str,
        deployment_incarnation: &str,
    ) -> Result<Self, CatalogConnectionError> {
        let mut catalog = Self::connect_inner(redis_url, namespace, None).await?;
        catalog
            .configure_deployment_incarnation(deployment_incarnation)
            .map_err(|error| {
                catalog_connection_error(CatalogConnectionStage::AuthorityProfile, error)
            })?;
        Ok(catalog)
    }

    /// TLS-configured variant of [`Self::connect_for_recovery`].
    pub async fn connect_for_recovery_with_tls(
        redis_url: &str,
        namespace: &str,
        deployment_incarnation: &str,
        tls: RedisTlsOptions,
    ) -> Result<Self, CatalogError> {
        Self::connect_for_recovery_with_tls_staged(
            redis_url,
            namespace,
            deployment_incarnation,
            tls,
        )
        .await
        .map_err(CatalogConnectionError::into_catalog_error)
    }

    /// [`Self::connect_for_recovery_with_tls`] keeping the bounded stage,
    /// lane and failure class for operator diagnostics.
    pub async fn connect_for_recovery_with_tls_staged(
        redis_url: &str,
        namespace: &str,
        deployment_incarnation: &str,
        tls: RedisTlsOptions,
    ) -> Result<Self, CatalogConnectionError> {
        let mut catalog = Self::connect_inner(redis_url, namespace, Some(tls)).await?;
        catalog
            .configure_deployment_incarnation(deployment_incarnation)
            .map_err(|error| {
                catalog_connection_error(CatalogConnectionStage::AuthorityProfile, error)
            })?;
        Ok(catalog)
    }

    /// Configure the operator-provisioned owner-fencing incarnation. This
    /// only changes local configuration; `activate_deployment_incarnation`
    /// performs the separate Redis authority transition.
    pub fn configure_deployment_incarnation(
        &mut self,
        deployment_incarnation: &str,
    ) -> Result<(), CatalogError> {
        validate_identifier(deployment_incarnation, MAX_IDENTIFIER_BYTES)?;
        if self
            .deployment_incarnation
            .as_deref()
            .is_some_and(|current| current != deployment_incarnation)
        {
            return Err(CatalogError::Conflict(
                "deployment incarnation configuration",
            ));
        }
        if self.shared.cluster_router.is_some() {
            self.shared.lane_group.configure_cluster_fence(
                self.active_incarnation_key(),
                self.redis_run_id_key(),
                deployment_incarnation,
            )?;
        }
        if self.deployment_incarnation.is_none() {
            self.deployment_incarnation = Some(Arc::from(deployment_incarnation));
        }
        Ok(())
    }

    /// Single relay only (M6-C65): let this catalog's lanes adopt a new Redis
    /// run the namespace allows -- one an operator re-attested with
    /// `rebind-redis-run`, or, with a continuity witness, one holding this
    /// process's last acknowledged token.  A catalog that never calls this,
    /// including every `[cluster]` relay's, refuses any run but the one it
    /// connected to, as before M6-C65.  Calling it again is a no-op; after the
    /// configured incarnation changed it is a `Conflict` and the first scope
    /// is kept.
    pub fn enable_run_rebinding(&self) -> Result<(), CatalogError> {
        self.reject_cluster_restart_rebinding()?;
        let incarnation = self.configured_incarnation()?;
        self.shared.lane_group.binding().set_scope(RebindScope {
            incarnation: incarnation.to_owned(),
            incarnation_key: self.active_incarnation_key(),
            run_key: self.redis_run_id_key(),
            continuity_key: self.continuity_key(),
        })
    }

    /// Compatibility bootstrap/fixture path for setting the configured
    /// incarnation as active. Production recovery must use
    /// `activate_deployment_incarnation_with_approval`, which verifies an
    /// external approval and a fresh durable-catalog observation first. This
    /// method is idempotent for the same incarnation and Redis run, or
    /// installs a different incarnation when no live owner exists. A Redis
    /// run change requires a different incarnation and never promotes
    /// automatically.
    pub async fn activate_deployment_incarnation(&self) -> Result<(), CatalogError> {
        if self.shared.cluster_router.is_some() {
            return Err(CatalogError::InvalidInput(
                "Redis Cluster requires first activation or approval-gated recovery",
            ));
        }
        let incarnation = self.configured_incarnation()?;
        let reply: Vec<String> = self
            .eval(
                SCRIPT_ACTIVATE_INCARNATION,
                &[
                    self.active_incarnation_key(),
                    self.tenants_index(),
                    self.redis_run_id_key(),
                ],
                &[
                    self.prefix.to_string(),
                    incarnation.to_owned(),
                    bound_run_id().to_owned(),
                ],
            )
            .await?;
        match reply.first().map(String::as_str) {
            Some("ok") => Ok(()),
            Some("busy") => Err(CatalogError::OwnerBusy),
            Some("bound") => Err(CatalogError::Conflict("owner lease scan bound")),
            Some("mismatch") => Err(CatalogError::Conflict("active deployment incarnation")),
            _ => Err(CatalogError::Serialization(
                "invalid Redis incarnation reply".into(),
            )),
        }
    }

    /// Operator bootstrap: make the configured incarnation the first active
    /// incarnation of a namespace that holds **no key at all** (task row
    /// M6-C21).
    ///
    /// This is deliberately narrower than
    /// [`Self::activate_deployment_incarnation`], which also *replaces* an
    /// incarnation when no live owner exists -- a transition that, outside a
    /// disposable fixture, belongs to the approved recovery workflow.  Here any
    /// existing active incarnation, Redis run binding or other namespace key is
    /// a refusal, so a shipped command built on this can never become a way to
    /// move a live deployment to a new incarnation without recovery approval.
    /// The incarnation and the Redis run id are written in the same script that
    /// proves the namespace empty.
    pub async fn activate_first_deployment_incarnation(&self) -> Result<(), CatalogError> {
        let incarnation = self.configured_incarnation()?;
        let reply: Vec<String> = self
            .eval(
                SCRIPT_ACTIVATE_FIRST_INCARNATION,
                &[self.active_incarnation_key(), self.redis_run_id_key()],
                &[
                    self.prefix.to_string(),
                    incarnation.to_owned(),
                    bound_run_id().to_owned(),
                    MAX_SEED_SCAN_KEYS.to_string(),
                ],
            )
            .await?;
        match reply.first().map(String::as_str) {
            Some("ok") => Ok(()),
            Some("active") => Err(CatalogError::Conflict(
                "namespace already has a deployment incarnation; changing it requires recovery",
            )),
            Some("occupied") => Err(CatalogError::Conflict(
                "namespace is not empty; first activation requires an empty namespace",
            )),
            Some("bound") => Err(CatalogError::Conflict("namespace scan bound")),
            _ => Err(CatalogError::Serialization(
                "invalid Redis incarnation reply".into(),
            )),
        }
    }

    /// The authority identity this catalog is bound to now (M6-C65). For
    /// standalone Redis this is the server process run ID. For Redis Cluster
    /// it also includes the selected primary node ID and slot config epoch.
    pub fn bound_redis_run_id(&self) -> String {
        self.shared.lane_group.binding().run_id()
    }

    /// How many times this catalog has moved its binding to a restarted
    /// Redis run (M6-C65).
    pub fn redis_run_rebinds(&self) -> u64 {
        self.shared.lane_group.binding().rebinds()
    }

    /// Operator re-attestation after an orderly Redis restart (M6-C65,
    /// `tunnel-relay rebind-redis-run`): move the namespace's run binding to
    /// the run this connection verified, so `serve` accepts the namespace
    /// again without reprovisioning.
    ///
    /// One script refuses a namespace without its incarnation or run binding
    /// (never activated, or Redis came back empty) and a namespace whose
    /// incarnation is not the configured one, and otherwise writes only the
    /// run binding.  It cannot tell a restart that kept every acknowledged
    /// write from a restore of an older consistent snapshot: the caller's
    /// declaration that Redis restarted from its own persistence is what
    /// covers that, and a relay that stayed up across the restart proves it
    /// instead with its continuity witness
    /// ([`Self::enable_restart_continuity`]).
    pub async fn rebind_restarted_redis_run(&self) -> Result<RedisRunRebind, CatalogError> {
        self.reject_cluster_restart_rebinding()?;
        let incarnation = self.configured_incarnation()?;
        let reply: Vec<String> = self
            .eval(
                SCRIPT_OPERATOR_REBIND_RUN,
                &[self.active_incarnation_key(), self.redis_run_id_key()],
                &[incarnation.to_owned(), bound_run_id().to_owned()],
            )
            .await?;
        match reply.as_slice() {
            [status, current] if status == "current" => Ok(RedisRunRebind::AlreadyCurrent {
                run_id: current.clone(),
            }),
            [status, previous, current] if status == "rebound" => Ok(RedisRunRebind::Rebound {
                previous_run_id: previous.clone(),
                run_id: current.clone(),
            }),
            [status] if status == "unbound" => Err(CatalogError::Conflict(NAMESPACE_UNBOUND)),
            [status] if status == "incarnation" => {
                Err(CatalogError::Conflict("active deployment incarnation"))
            }
            _ => Err(CatalogError::Serialization(
                "invalid Redis run binding reply".into(),
            )),
        }
    }

    /// Single relay only (M6-C65): keep a continuity witness in this process
    /// and write its first token, so that after an in-place Redis restart the
    /// lanes can re-bind to the new run when, and only when, Redis still holds
    /// this process's last acknowledged token.  The caller then calls
    /// [`Self::advance_restart_continuity`] every `interval`, and
    /// [`Self::disable_restart_continuity`] if it stops doing so.
    ///
    /// Refused unless run re-binding is enabled
    /// ([`Self::enable_run_rebinding`]) and `CONFIG GET` shows `appendonly
    /// yes`, `appendfsync always` and `no-appendfsync-on-rewrite no`: with a
    /// looser policy a crash can lose acknowledged writes made after the last
    /// token, which the witness cannot see.  A refused `CONFIG GET` is refused
    /// the same way.  The lanes check the same settings again on the new run
    /// before every token re-binding.  Sound for one Redis restarting from its
    /// own AOF only, not across failover or replica promotion (see
    /// `lane.rs`).
    pub async fn enable_restart_continuity(&self, interval: Duration) -> Result<(), CatalogError> {
        self.reject_cluster_restart_rebinding()?;
        self.configured_incarnation()?;
        if !self.shared.lane_group.binding().has_scope() {
            return Err(CatalogError::InvalidInput(
                "restart continuity requires run re-binding",
            ));
        }
        if !self.bound_persistence_is_sound().await? {
            return Err(CatalogError::Conflict(PERSISTENCE_UNSOUND));
        }
        self.shared
            .lane_group
            .binding()
            .enable_witness(interval)
            .await;
        self.advance_restart_continuity().await
    }

    /// Keep the continuity witness in a file too, so that a relay started
    /// after a Redis restart can prove what a serving one does (T3C-47).  Call
    /// it once, before [`Self::enable_restart_continuity`].
    ///
    /// # Errors
    /// The file is there and cannot be read.
    pub async fn keep_restart_witness(
        &self,
        witness: RestartWitness,
    ) -> Result<(), std::io::Error> {
        self.shared.lane_group.binding().keep_file(witness).await
    }

    /// Whether the file of [`Self::keep_restart_witness`] could be written the
    /// last time.  `true` without one.
    pub fn restart_witness_is_kept(&self) -> bool {
        self.shared.lane_group.binding().file_is_kept()
    }

    /// Remove the continuity token from Redis, for a relay that serves
    /// without one.  A token that stays while the catalog changes would match
    /// the file of a relay that kept one before (T3C-47).
    ///
    /// # Errors
    /// Redis cannot be used, or the namespace is not bound to this run.
    pub async fn clear_restart_continuity(&self) -> Result<(), CatalogError> {
        let incarnation = self.configured_incarnation()?.to_owned();
        let keys = [
            self.active_incarnation_key(),
            self.redis_run_id_key(),
            self.continuity_key(),
        ];
        let arguments = [incarnation, bound_run_id().to_owned()];
        let reply: Vec<String> = self
            .eval(SCRIPT_CLEAR_CONTINUITY, &keys, &arguments)
            .await?;
        match reply.first().map(String::as_str) {
            Some("ok") => Ok(()),
            Some("unbound") => Err(CatalogError::Conflict(NAMESPACE_UNBOUND)),
            _ => Err(CatalogError::Conflict(RUN_BINDING_CHANGED)),
        }
    }

    /// Bind the namespace to the Redis run this catalog is connected to, if
    /// `witness` proves that it restarted with everything it had
    /// acknowledged.  For a catalog connected without the incarnation check,
    /// by a relay that is starting (T3C-47).
    ///
    /// Redis must hold a token of the file and show the persistence that
    /// [`Self::enable_restart_continuity`] requires.  The decision is the one
    /// a serving relay's lanes make, by the same script.
    ///
    /// # Errors
    /// `Conflict` with the class `run_changed` (no whole file), `continuity`
    /// (another token: an older or another Redis), `persistence` or `unbound`
    /// (an empty Redis).  Nothing is written then.
    pub async fn adopt_restarted_run(&self, witness: &RestartWitness) -> Result<(), CatalogError> {
        self.reject_cluster_restart_rebinding()?;
        let incarnation = self.configured_incarnation()?.to_owned();
        // A file that cannot be read proves as little as one that is not there.
        let tokens = witness.load().ok().flatten();
        let mut arguments = vec![incarnation, bound_run_id().to_owned()];
        let sound = match &tokens {
            Some(_) => self.bound_persistence_is_sound().await?,
            None => false,
        };
        match &tokens {
            Some(tokens) if sound => {
                arguments.push("1".to_owned());
                arguments.extend(tokens.iter().cloned());
            }
            _ => arguments.push("0".to_owned()),
        }
        let keys = [
            self.active_incarnation_key(),
            self.redis_run_id_key(),
            self.continuity_key(),
        ];
        let reply: Vec<String> = self
            .eval(lane::SCRIPT_REBIND_RUN, &keys, &arguments)
            .await?;
        Err(CatalogError::Conflict(
            match reply.first().map(String::as_str) {
                Some("ok" | "rebound") => return Ok(()),
                Some("unbound") => NAMESPACE_UNBOUND,
                Some("continuity") => CONTINUITY_MISMATCH,
                Some("incarnation") => "active deployment incarnation or Redis authority run",
                Some("run") if tokens.is_some() => PERSISTENCE_UNSOUND,
                Some("run") => RUN_BINDING_CHANGED,
                _ => {
                    return Err(CatalogError::Serialization(
                        "invalid Redis run binding reply".into(),
                    ));
                }
            },
        ))
    }

    fn reject_cluster_restart_rebinding(&self) -> Result<(), CatalogError> {
        if self.shared.cluster_router.is_some() {
            Err(CatalogError::InvalidInput(
                "Redis Cluster changes require approval-gated catalog recovery",
            ))
        } else {
            Ok(())
        }
    }

    /// `CONFIG GET` on the bound run: whether it makes every acknowledged
    /// write durable (M6-C65).  A refusal from Redis (`NOPERM`, an unknown or
    /// renamed command) is `false`: nothing proves the writes durable.
    async fn bound_persistence_is_sound(&self) -> Result<bool, CatalogError> {
        let mut command = redis::cmd("CONFIG");
        command
            .arg("GET")
            .arg("appendonly")
            .arg("appendfsync")
            .arg("no-appendfsync-on-rewrite");
        match self.shared.connection.query::<Vec<String>>(&command).await {
            Ok(pairs) => Ok(lane::persistence_is_sound(&pairs)),
            Err(CatalogError::Database(error)) if error.code().is_some() => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// Stop re-binding on continuity tokens (M6-C65): the relay's token loop
    /// ended, so the last token no longer bounds what Redis acknowledged.  A
    /// restarted Redis is then refused as `run_changed` until an operator
    /// re-attests it.
    pub fn disable_restart_continuity(&self) {
        self.shared.lane_group.binding().disable_witness();
    }

    /// Write a new continuity token (M6-C65).  The token is recorded as a
    /// candidate before dispatch, becomes the only candidate once Redis
    /// acknowledges it and the bound run still shows durable persistence
    /// (only then does its acknowledgement count for freshness), is dropped
    /// when the write definitely did not happen, and stays a candidate when
    /// its outcome is unknown or the bound run is not durable.  The script writes
    /// only while the namespace is bound to this configured incarnation and
    /// to the run the lane verified.
    pub async fn advance_restart_continuity(&self) -> Result<(), CatalogError> {
        let incarnation = self.configured_incarnation()?.to_owned();
        let binding = self.shared.lane_group.binding();
        if !binding.witness_enabled().await {
            return Err(CatalogError::InvalidInput(
                "restart continuity is not enabled",
            ));
        }
        let token = Uuid::new_v4().simple().to_string();
        binding.continuity_dispatching(&token).await;
        let result: Result<Vec<String>, CatalogError> = self
            .shared
            .connection
            .query_eval(
                SCRIPT_ADVANCE_CONTINUITY,
                &[
                    self.active_incarnation_key(),
                    self.redis_run_id_key(),
                    self.continuity_key(),
                ],
                &[incarnation, bound_run_id().to_owned(), token.clone()],
                true,
            )
            .await;
        let refused = match result {
            Ok(reply) => match reply.first().map(String::as_str) {
                Some("ok") => {
                    // The token is in Redis, but it bounds the loss window
                    // only if the run that holds it is durable *now*: a
                    // runtime `CONFIG SET appendfsync everysec` on the bound
                    // run is invisible to the new run's check after a crash.
                    // Record the acknowledgement only after the bound run
                    // still shows the durable settings (M6-C65 review), so
                    // the freshness bound refuses a token re-binding within
                    // one interval plus the deadlines of a downgrade.  The
                    // token stays a candidate either way.
                    return match self.bound_persistence_is_sound().await {
                        Ok(true) => {
                            binding.continuity_acknowledged(&token).await;
                            Ok(())
                        }
                        Ok(false) => {
                            // A crash now could lose what comes after the
                            // token, and no one would see it.
                            binding.forget_file().await;
                            Err(CatalogError::Conflict(PERSISTENCE_UNSOUND))
                        }
                        Err(error) => Err(error),
                    };
                }
                Some("unbound") => CatalogError::Conflict(NAMESPACE_UNBOUND),
                Some("incarnation") => CatalogError::Conflict("active deployment incarnation"),
                Some("run") => CatalogError::Conflict(RUN_BINDING_CHANGED),
                _ => CatalogError::Serialization("invalid Redis continuity reply".into()),
            },
            Err(error @ CatalogError::WriteOutcomeUnknown(_)) => return Err(error),
            Err(error) => error,
        };
        binding.continuity_not_written(&token).await;
        Err(refused)
    }

    pub(super) async fn ensure_active_incarnation(&self) -> Result<(), CatalogError> {
        self.ensure_active_incarnation_classified()
            .await
            .map_err(|(error, _)| error)
    }

    /// [`Self::ensure_active_incarnation`] with the bounded class of a
    /// refusal (M6-C65): `unbound` when the namespace has no incarnation or
    /// run binding (never activated, or Redis came back without its data),
    /// `run_changed` when it is bound to an earlier Redis run (Redis
    /// restarted and nothing re-attested it), and the error's own class for
    /// a different incarnation.  The error itself keeps the one conflict
    /// label callers already match.
    pub(super) async fn ensure_active_incarnation_classified(
        &self,
    ) -> Result<(), (CatalogError, Option<CatalogConnectionFailure>)> {
        let incarnation = self
            .configured_incarnation()
            .map_err(|error| (error, None))?;
        let reply: Vec<String> = self
            .eval(
                SCRIPT_ENSURE_INCARNATION,
                &[
                    self.active_incarnation_key(),
                    self.tenants_index(),
                    self.redis_run_id_key(),
                ],
                &[incarnation.to_owned(), bound_run_id().to_owned()],
            )
            .await
            .map_err(|error| (error, None))?;
        let refused = |failure| {
            Err((
                CatalogError::Conflict("active deployment incarnation or Redis authority run"),
                failure,
            ))
        };
        match reply.first().map(String::as_str) {
            Some("ok") => Ok(()),
            Some("unbound") => refused(Some(CatalogConnectionFailure::Unbound)),
            Some("run") => refused(Some(CatalogConnectionFailure::RunChanged)),
            Some("mismatch") => refused(None),
            _ => Err((
                CatalogError::Serialization("invalid Redis incarnation reply".into()),
                None,
            )),
        }
    }
}

/// The one place a catalog Redis client is built, for every lane, the
/// recovery scanner and the primary connection alike.
pub(super) fn build_catalog_client(
    redis_url: &str,
    tls: Option<RedisTlsOptions>,
) -> Result<redis::Client, CatalogConnectionError> {
    let client = match tls {
        Some(tls) => {
            let connection_info = catalog_connection_info(redis_url)?;
            if !matches!(
                connection_info.addr(),
                redis::ConnectionAddr::TcpTls {
                    insecure: false,
                    ..
                }
            ) {
                return Err(catalog_connection_error(
                    CatalogConnectionStage::TlsSetup,
                    CatalogError::InvalidInput(
                        "Redis TLS connection requires a verified rediss:// URL",
                    ),
                ));
            }
            let certificates = tls.into_redis_certificates().map_err(|error| {
                catalog_connection_error(CatalogConnectionStage::TlsSetup, error)
            })?;
            redis::Client::build_with_tls(connection_info, certificates).map_err(|error| {
                catalog_connection_error(CatalogConnectionStage::ConnectionEstablishment, error)
            })?
        }
        None => redis::Client::open(catalog_connection_info(redis_url)?).map_err(|error| {
            catalog_connection_error(CatalogConnectionStage::ConnectionEstablishment, error)
        })?,
    };
    Ok(client)
}

/// Parse `redis_url` and disable Nagle's algorithm on its sockets (task row
/// M6-C124).  Every catalog lane is a request/reply lane of small commands on
/// the authorization path of each consumer request, and redis-rs leaves
/// `TCP_NODELAY` off by default, so a command written behind an
/// unacknowledged one could wait out the peer's delayed ACK.
pub(super) fn catalog_connection_info(
    redis_url: &str,
) -> Result<redis::ConnectionInfo, CatalogConnectionError> {
    let connection_info = redis_url.into_connection_info().map_err(|error| {
        catalog_connection_error(CatalogConnectionStage::ConnectionEstablishment, error)
    })?;
    let tcp_settings = connection_info.tcp_settings().clone().set_nodelay(true);
    Ok(connection_info.set_tcp_settings(tcp_settings))
}

/// The redis-rs connection configuration every authority connection uses.
///
/// redis-rs applies its own per-command response deadline inside the
/// multiplexed connection, measured from the moment the command is written
/// until its reply arrives.  It is set to the documented two-second
/// authority bound here (the library default is 500 ms) so that deadline,
/// like the catalog's outer one, bounds the authority's reply and nothing
/// else; a reply slower than that is reported as a timeout distinct from a
/// severed connection.  The connection timeout is set to `connect_budget`
/// (the library default is one second, M6-C73), and callers apply the same
/// budget around the call, so neither deadline undercuts the other, lane
/// reconnects inside a running relay included (see
/// [`REDIS_CONNECT_TIMEOUT`]).  Host names are
/// resolved by [`CatalogResolver`], so a lookup failure is classified `dns`.
pub(crate) fn connection_config(connect_budget: Duration) -> redis::AsyncConnectionConfig {
    redis::AsyncConnectionConfig::new()
        .set_response_timeout(Some(REDIS_OPERATION_TIMEOUT))
        .set_connection_timeout(Some(connect_budget))
        .set_dns_resolver(CatalogResolver)
}

/// The system resolver, with a failed or empty lookup reported as the typed
/// [`crate::error::DnsLookupFailed`] instead of redis-rs's generic
/// "invalid client config" or an untyped I/O error.
pub(super) struct CatalogResolver;

impl redis::io::AsyncDNSResolver for CatalogResolver {
    fn resolve<'a, 'b: 'a>(
        &'a self,
        host: &'b str,
        port: u16,
    ) -> redis::RedisFuture<'a, Box<dyn Iterator<Item = std::net::SocketAddr> + Send + 'a>> {
        Box::pin(async move {
            let lookup_failed =
                || redis::RedisError::from(std::io::Error::other(crate::error::DnsLookupFailed));
            let addresses: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host, port))
                .await
                .map_err(|_| lookup_failed())?
                .collect();
            if addresses.is_empty() {
                return Err(lookup_failed());
            }
            Ok(Box::new(addresses.into_iter())
                as Box<dyn Iterator<Item = std::net::SocketAddr> + Send>)
        })
    }
}

/// Open one multiplexed connection within `connect_budget`, applied both
/// inside redis-rs (through `config`) and around it.
pub(super) async fn connect_within(
    client: &redis::Client,
    config: &redis::AsyncConnectionConfig,
    connect_budget: Duration,
) -> Result<MultiplexedConnection, CatalogConnectionError> {
    tokio::time::timeout(
        connect_budget,
        client.get_multiplexed_async_connection_with_config(config),
    )
    .await
    .map_err(|_| {
        catalog_connection_error(
            CatalogConnectionStage::ConnectionEstablishment,
            redis_timeout(),
        )
    })?
    .map_err(|error| {
        catalog_connection_error(CatalogConnectionStage::ConnectionEstablishment, error)
    })
}

/// Open one lane connection with redis-rs and verify the primary's identity.
/// Production passes [`connection_config`]`(`[`REDIS_CONNECT_TIMEOUT`]`)`;
/// the lane tests substitute a slow resolver (M6-C74).  The outer budget is
/// always [`REDIS_CONNECT_TIMEOUT`].
pub(super) async fn open_verified_connection_with(
    client: &redis::Client,
    config: &redis::AsyncConnectionConfig,
) -> Result<(MultiplexedConnection, String), CatalogConnectionError> {
    let connection = connect_within(client, config, REDIS_CONNECT_TIMEOUT).await?;
    verify_connection_identity(connection).await
}

/// Complete the same bounded PING/INFO exchange used by configured catalog
/// startup.  Keeping this separate gives the in-process transport regression a
/// real redis-rs `MultiplexedConnection` seam, so it can distinguish an
/// injected AsyncWrite error from a peer/read-side close without inferring direction from
/// the remote socket's last observed command.
pub(super) async fn verify_connection_identity(
    mut connection: MultiplexedConnection,
) -> Result<(MultiplexedConnection, String), CatalogConnectionError> {
    tokio::time::timeout(
        REDIS_OPERATION_TIMEOUT,
        redis::cmd("PING").query_async::<String>(&mut connection),
    )
    .await
    .map_err(|_| catalog_connection_error(CatalogConnectionStage::Ping, redis_timeout()))?
    .map_err(|error| catalog_connection_error(CatalogConnectionStage::Ping, error))?;
    let info: String = tokio::time::timeout(
        REDIS_OPERATION_TIMEOUT,
        redis::cmd("INFO")
            .arg("server")
            .query_async(&mut connection),
    )
    .await
    .map_err(|_| {
        catalog_connection_error(CatalogConnectionStage::PrimaryIdentity, redis_timeout())
    })?
    .map_err(|error| catalog_connection_error(CatalogConnectionStage::PrimaryIdentity, error))?;
    let redis_run_id = parse_redis_run_id(&info).map_err(|error| {
        catalog_connection_error(CatalogConnectionStage::PrimaryIdentity, error)
            .with_failure(CatalogConnectionFailure::InvalidReply)
    })?;
    Ok((connection, redis_run_id))
}

pub(super) fn eval_command(script: &str, keys: &[String], args: &[String]) -> redis::Cmd {
    let mut command = redis::cmd("EVAL");
    command.arg(script).arg(keys.len() as i64);
    for key in keys {
        command.arg(key);
    }
    for arg in args {
        command.arg(arg);
    }
    command
}

pub(super) fn redis_timeout() -> redis::RedisError {
    redis::RedisError::from(std::io::Error::new(
        std::io::ErrorKind::TimedOut,
        "Redis catalog operation timed out",
    ))
}

pub(super) fn catalog_connection_error(
    stage: CatalogConnectionStage,
    error: impl Into<CatalogError>,
) -> CatalogConnectionError {
    CatalogConnectionError::new(stage, error.into())
}

pub(super) fn parse_redis_run_id(info: &str) -> Result<String, CatalogError> {
    let run_id = info
        .lines()
        .find_map(|line| line.strip_prefix("run_id:"))
        .map(str::trim)
        .filter(|value| !value.is_empty() && value.len() <= 128)
        .ok_or(CatalogError::InvalidInput("Redis server run id"))?;
    Ok(run_id.to_owned())
}
