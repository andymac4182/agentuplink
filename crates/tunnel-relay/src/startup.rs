//! Process-boundary startup shared by the `tunnel-relay` executable and a
//! host process that embeds the relay (task row E1-05).
//!
//! Everything here reads operator-provisioned files: the OIDC JWKS, the peer
//! TLS identity, the membership trust keys and, for an embedded relay, the
//! device certificate authority.  It moved here from the executable unchanged
//! so that the embedded start and `serve` share the same cluster bootstrap.
//! Only a relay with its own device listener can opt in to quiet TLS.

use std::{error::Error, fs, io::Cursor, sync::Arc, time::Duration};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::Deserialize;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tunnel_catalog::{
    CatalogConnectionFailure, CatalogError, CatalogFixture, RedisCatalog, SharedCatalog,
};
use tunnel_cluster::membership::TrustedPublisherKey;
use tunnel_cluster_runtime::even_out::{EvenOut, LOOK};
use tunnel_protocol::congestion::MasqueCongestion;
use tunnel_transport::{
    PeerCarrier, PeerClient, PeerCongestion, PeerSilence, PeerTcpListener, PeerTransportLimits,
    RotatingPeerIdentity, SharedPeerPins, SpkiSha256, spki_sha256_from_der,
};

use crate::{
    HttpForwardExports, MembershipReadiness, MembershipRuntime, MembershipRuntimeConfig,
    MembershipRuntimeError, MembershipUnreadyReason, MembershipVersionStateIdentity,
    MembershipVersionStateStore, PeerListenerConfig, PeerReadiness, PeerRouteTarget, PeerRuntime,
    RelayBeaconTiming, RelayLiveness, RelayOptions, RunningRelay, ServeConfig,
    device_credentials::DeviceCredentials,
    membership_runtime::PeerInvalidationCallback,
    peer_rekey::{PeerRekey, PeerRekeyConfig},
    redis_connection::{self, RedisConnectionError, RedisConnectionStage, RedisTlsMaterialPaths},
    routing::{OwnerRouter, RelayIdentity},
};

/// A startup failure.  The concrete error is kept, so a caller that needs a
/// typed cause (the executable's exit codes) can still downcast to it.
pub type StartupError = Box<dyn Error + Send + Sync>;

/// Build the device listener's TLS profile. A direct relay authenticates
/// devices here. CloudFront and protected-proxy profiles authenticate their
/// final TLS hop here, then the device router verifies the forwarded viewer
/// certificate on every request. Proxy profiles use client authentication and
/// disable resumption.
pub fn device_listener_tls(
    config: &ServeConfig,
) -> Result<Arc<rustls::ServerConfig>, StartupError> {
    config.cloudfront_pins()?;
    config.protected_proxy_pins()?;
    let certificate = fs::read(&config.device_tls_cert_chain)?;
    crate::certificate_expiry::observe(
        crate::certificate_expiry::ServingCertificate::DeviceServer,
        &certificate,
    );
    let key = fs::read(&config.device_tls_private_key)?;
    if let Some(proxy) = &config.protected_proxy {
        // This also reads and validates the separate device/viewer trust root.
        config.protected_proxy_options()?;
        let last_hop_ca = fs::read(&proxy.last_hop_client_ca)
            .map_err(|_| "cannot read protected proxy last-hop client CA bundle")?;
        return Ok(tunnel_transport::load_server_config_from_pem_with_alpn(
            &certificate,
            &key,
            Some(&last_hop_ca),
            &[b"http/1.1"],
        )?);
    }
    if let Some(edge) = &config.cloudfront {
        let origin_ca = fs::read(&edge.origin_client_ca)
            .map_err(|_| "cannot read CloudFront origin client CA bundle")?;
        return Ok(tunnel_transport::load_server_config_from_pem_with_alpn(
            &certificate,
            &key,
            Some(&origin_ca),
            &[b"http/1.1"],
        )?);
    }
    let device_ca = fs::read(&config.device_tls_client_ca)?;
    Ok(tunnel_transport::load_direct_device_server_config_from_pem(
        &certificate,
        &key,
        &device_ca,
    )?)
}

/// What a cluster relay serves its public routes on.
pub enum ClusterListeners {
    /// The relay's own consumer and device TLS listeners.
    Public {
        consumer_listener: TcpListener,
        device_listener: TcpListener,
        consumer_tls: Arc<rustls::ServerConfig>,
        device_tls: Arc<rustls::ServerConfig>,
    },
    /// No public listener: the host process serves the relay's routes
    /// ([`RunningRelay::embedded`]).  `device_ca_pem` is the content of
    /// `device_tls_client_ca`, which key proofs are verified against.
    Embedded { device_ca_pem: Vec<u8> },
}

/// A serving cluster relay and everything its orderly shutdown must join.
pub struct ClusterRelay {
    pub running: RunningRelay,
    device_credentials: Option<Arc<DeviceCredentials>>,
    pub peer_runtime: Arc<PeerRuntime>,
    peer_task: tokio::task::JoinHandle<()>,
    surrender_task: tokio::task::JoinHandle<()>,
    rekey_task: tokio::task::JoinHandle<()>,
    /// The live peer-key rotation; the executable stages a successor through
    /// it on `SIGHUP`.
    pub rekey: Arc<PeerRekey>,
    /// The runtime whose immutable, redacted snapshot backs the optional
    /// same-user operator status socket.
    membership_runtime: Arc<MembershipRuntime>,
    membership_handle: crate::MembershipRuntimeHandle,
    shutdown: CancellationToken,
    /// How long the exits get to move before a stop.
    leave: std::time::Duration,
    /// This process's liveness beacon (E1-14): refreshed by `beacon_task`
    /// until the relay has drained, then deleted by [`Self::shutdown`].
    liveness: Arc<RelayLiveness>,
    beacon_task: tokio::task::JoinHandle<()>,
    /// Stops `beacon_task` if the relay is dropped without `shutdown`; the
    /// beacon then lapses by its lifetime, as after a crash.
    beacon_guard: tokio_util::sync::DropGuard,
    registration: Option<redis_peers::Registration>,
}

impl ClusterRelay {
    /// Read the current signed-membership status from the runtime's
    /// immutable snapshot. Used only by the opt-in local operator status
    /// projection; it does not reconcile or renew membership.
    #[must_use]
    pub fn membership_snapshot(&self) -> crate::MembershipSnapshot {
        self.membership_runtime.snapshot()
    }

    /// The relay's shutdown token.  It is cancelled by [`Self::shutdown`] and
    /// by any relay task that fails.
    #[must_use]
    pub fn shutdown_token(&self) -> CancellationToken {
        self.shutdown.clone()
    }

    /// Let the exits go to other relays, for as long as
    /// `cluster.leave_seconds` allows, and only the first time
    /// ([`RunningRelay::let_exits_go`]). Callers are still served, so a host
    /// with a listener of its own closes that one afterwards.
    pub async fn let_exits_go(&mut self) {
        let window = std::mem::take(&mut self.leave);
        if !window.is_zero() {
            self.running.let_exits_go(window).await;
        }
    }

    /// Drain and stop: the relay is unready, device ownership leases are
    /// released, the departure is announced, the peer listener stops, and
    /// every task is cancelled and joined (`RunningRelay::shutdown` has the
    /// order).
    ///
    /// # Errors
    /// The first failure among the relay, the peer readiness task and the
    /// membership runtime; every one is still joined.
    pub async fn shutdown(mut self) -> Result<(), StartupError> {
        self.let_exits_go().await;
        let Self {
            running,
            device_credentials,
            peer_runtime,
            peer_task,
            surrender_task,
            rekey_task,
            rekey: _,
            membership_runtime: _,
            membership_handle,
            shutdown,
            leave: _,
            liveness,
            beacon_task,
            beacon_guard,
            registration,
        } = self;
        // Unready from here; a peer's probe is still answered until the
        // peer listener stops, after the departure marker (E1-39).
        peer_runtime.begin_ordered_stop();
        if let Some(credentials) = device_credentials {
            credentials.drain().await;
        }
        // The shared token is NOT cancelled before `running.shutdown()`
        // (E1-33): cancelling first raced the actor into `close_all` ahead
        // of the explicit shutdown request.  `RunningRelay::shutdown`
        // requests the actor's shutdown and then cancels the same token on
        // every path; the cancel below only covers the tasks that share it.
        let running_result = running.shutdown().await;
        // The membership runtime ends after the relay, not before it
        // (MPATH-07).  Its end withdraws every peer pin, which closes the
        // peer connections: a request forwarded here while the owners were
        // being released then found a closed connection and no departure
        // marker, and made the relay that sent it refuse all its callers.
        // Until here a revoked peer is cut off as at any other time.
        membership_handle.cancel();
        shutdown.cancel();
        let peer_result = peer_task
            .await
            .map_err(|error| format!("peer readiness task failed: {error}"));
        let _ = rekey_task.await;
        let _ = surrender_task.await;
        let membership_result = membership_handle.shutdown().await;
        // The relay has drained and its ownership release has run.
        // `RunningRelay::shutdown` announced the departure (marker written,
        // beacon deleted) when that release was complete (E1-33), and
        // stopped the peer listener only after that (E1-39).  Stop the
        // beacon writer and delete the beacon here for the cases where it
        // was not announced (best effort, this exact boot only): peers then
        // excuse the stop after the absence confirmations, without waiting
        // out the beacon lifetime.
        drop(beacon_guard);
        let _ = beacon_task.await;
        let _ = liveness.clear().await;
        // Keep renewing until forwarded work, fenced ownership, departure
        // and listener shutdown have completed.
        if let Some(registration) = registration {
            registration.stop().await?;
        }
        running_result?;
        peer_result?;
        membership_result?;
        Ok(())
    }
}

/// Bind the private peer listener's UDP socket (task row E1-49).
///
/// The socket is bound without address reuse, deliberately.  UDP has no
/// `TIME_WAIT`: the port of a relay that exited or was killed is free at
/// once, so a restart needs none.  With `SO_REUSEADDR` or `SO_REUSEPORT` a
/// second process could bind the same port while the first still runs and
/// take or split its peers' datagrams, where a refused start is the answer a
/// duplicated node must get.  What a refusal here means is therefore that
/// another socket holds the port now, and the error says which of the
/// relay's sockets was refused: an embedded relay binds no other, and its
/// host saw only `Address already in use`.  The address is not echoed.
#[cfg(feature = "http3")]
fn bind_peer_socket(address: std::net::SocketAddr) -> Result<std::net::UdpSocket, StartupError> {
    std::net::UdpSocket::bind(address).map_err(|error| {
        format!(
            "the cluster peer listener could not bind its UDP socket ([cluster].peer_bind): {error}"
        )
        .into()
    })
}

/// Bind the private peer listener's TCP socket, for the carriers that use one.
async fn bind_peer_tcp(address: std::net::SocketAddr) -> Result<TcpListener, StartupError> {
    TcpListener::bind(address).await.map_err(|error| {
        format!(
            "the cluster peer listener could not bind its TCP socket ([cluster].peer_bind): {error}"
        )
        .into()
    })
}

/// Say what the relays use between them, and what a network in the middle
/// can see when the HTTP outside is not encrypted.
fn report_peer_transports(dials: &[PeerCarrier], accepts: &[PeerCarrier]) {
    tracing::info!(
        peer_transport = %crate::peer_runtime::names(dials),
        peer_accept = %crate::peer_runtime::names(accepts),
        "relay peer transports"
    );
    if dials
        .iter()
        .chain(accepts)
        .any(|carrier| carrier.is_plain())
    {
        tracing::warn!(
            "relay peer traffic may use unencrypted HTTP: its contents stay encrypted between the relays, and the network can see that they are relays, when they talk and how much"
        );
    }
}

/// Start a QUIC endpoint for relay peers on [`bind_peer_socket`]'s socket: the
/// listener with a server configuration, or the one that only dials.
///
/// The socket holds what arrives while the relay is busy, and the system
/// drops the rest. Its usual 200 KiB is less than one burst of a fast link,
/// and QUIC slows down for every loss.
#[cfg(feature = "http3")]
fn peer_endpoint(
    config: Option<quinn::ServerConfig>,
    address: std::net::SocketAddr,
) -> Result<quinn::Endpoint, StartupError> {
    let socket = bind_peer_socket(address)?;
    tunnel_masque::grow_udp_buffers(&socket);
    Ok(quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        config,
        socket,
        tunnel_masque::quic_runtime(),
    )?)
}

mod cluster_tunnel;
mod jwks;
mod jwks_http;
pub use cluster_tunnel::PeerCluster;
mod redis_peers;
pub use crate::caller_verification::caller_auth;
pub use jwks::{oidc_verifier, parse_jwks};

/// Connect the Redis catalog and refuse a namespace that was activated but
/// never provisioned (M6-C34), before anything can write to it.
///
/// # Errors
/// [`RedisConnectionError`] for every connection and provisioning refusal.
pub async fn open_catalog(config: &ServeConfig) -> Result<RedisCatalog, StartupError> {
    let catalog = redis_connection::connect_profile(
        &config.redis_endpoint()?,
        &config.redis_namespace,
        &config.deployment_incarnation,
        &tls_material(config),
        config.redis_cluster.as_ref(),
    )
    .await?;
    if let Err(error) = catalog.ensure_provisioned().await {
        let failure = CatalogConnectionFailure::classify(&error);
        let stage = match failure {
            CatalogConnectionFailure::Unprovisioned => RedisConnectionStage::AuthorityIdentity,
            _ => RedisConnectionStage::AuthorityConnection,
        };
        return Err(RedisConnectionError::CatalogConnectionFailed {
            stage,
            lane: None,
            failure,
        }
        .into());
    }
    Ok(catalog)
}

/// Confirm that an embedded relay's catalog is active and provisioned.
///
/// Hosts call this when their own policy does not authorize first
/// provisioning. It performs no writes.
///
/// A changed Redis run, incarnation mismatch, or an unprovisioned namespace
/// remains fail-closed.
pub async fn ensure_embedded_catalog_ready(catalog: &RedisCatalog) -> Result<(), StartupError> {
    catalog.verify_authority_staged().await?;
    catalog.ensure_provisioned().await?;
    Ok(())
}

/// Confirm an embedded catalog is ready, lazily building and validating
/// initial records only when this call observes an unbound namespace. Hosts
/// must call this only after their own, time-limited policy authorizes first
/// provisioning. Records are built before activation so invalid input cannot
/// mutate Redis. Concurrent starters may build records, but only the activation
/// winner attempts the atomic seed write; losers wait for its reservation.
/// Neither activation nor seed writes are retried after an uncertain result.
pub async fn ensure_embedded_catalog_ready_with<F>(
    catalog: &RedisCatalog,
    make_initial_records: F,
) -> Result<(), StartupError>
where
    F: FnOnce() -> Result<CatalogFixture, StartupError> + Send,
{
    let mut seed_error = None;
    if let Err(error) = catalog.verify_authority_staged().await {
        if error.failure() != CatalogConnectionFailure::Unbound {
            return Err(error.into());
        }
        let records = make_initial_records()?;
        records.validate()?;
        match catalog.activate_first_deployment_incarnation().await {
            Ok(()) => {
                if let Err(error) = catalog.provision_initial_catalog(&records).await {
                    seed_error = Some(error);
                }
            }
            // Another starter may have activated this namespace while this
            // connection was checking it. The provisioned marker and final
            // authority check distinguish that race from a stale deployment.
            Err(CatalogError::Conflict(_)) => {}
            Err(error) => return Err(error.into()),
        }
    }

    // The seed marker and all records are committed atomically. Poll only
    // this read-only marker; never repeat a seed after an ambiguous reply.
    for delay in [50, 100, 200, 400, 800, 1600] {
        if catalog.ensure_provisioned().await.is_ok() {
            catalog.verify_authority_staged().await?;
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(delay)).await;
    }
    if let Err(error) = catalog.ensure_provisioned().await {
        return Err(seed_error.unwrap_or(error).into());
    }
    catalog.verify_authority_staged().await?;
    Ok(())
}

/// [`open_catalog`] for a single relay that is about to serve.  If Redis
/// restarted while no relay was running, the token this machine kept decides
/// whether it came back with everything (T3C-47).
///
/// # Errors
/// As [`open_catalog`]; a Redis that is refused has the class `run_changed`,
/// `continuity`, `persistence` or `unbound`.
pub async fn open_serving_catalog(config: &ServeConfig) -> Result<RedisCatalog, StartupError> {
    // Redis Cluster mode is partition-bound and never adopts another Redis
    // run through the single-relay continuity shortcut.
    if config.redis_cluster.is_some() {
        return open_catalog(config).await;
    }
    let refused = match open_catalog(config).await {
        Err(error) => error,
        opened => return opened,
    };
    let run_changed = matches!(
        refused.downcast_ref(),
        Some(RedisConnectionError::CatalogConnectionFailed {
            failure: CatalogConnectionFailure::RunChanged,
            ..
        })
    );
    let Some(witness) = config.redis_restart_witness().filter(|_| run_changed) else {
        return Err(refused);
    };
    // Without the check that has just refused: the witness takes its place.
    let catalog = redis_connection::connect_for_first_activation(
        &config.redis_endpoint()?,
        &config.redis_namespace,
        &config.deployment_incarnation,
        &tls_material(config),
    )
    .await?;
    if let Err(error) = catalog.adopt_restarted_run(&witness).await {
        return Err(RedisConnectionError::CatalogConnectionFailed {
            stage: RedisConnectionStage::AuthorityIdentity,
            lane: None,
            failure: CatalogConnectionFailure::classify(&error),
        }
        .into());
    }
    eprintln!(
        "tunnel-relay: Redis restarted with everything this relay last wrote; namespace re-bound to the new Redis run"
    );
    open_catalog(config).await
}

fn tls_material(config: &ServeConfig) -> RedisTlsMaterialPaths {
    RedisTlsMaterialPaths {
        root_ca_path: config.redis_tls_root_ca_path.clone(),
        client_cert_path: config.redis_tls_client_cert_path.clone(),
        client_key_path: config.redis_tls_client_key_path.clone(),
    }
}

/// The restart proof is gone while an operator's command changes the catalog.
/// A relay that is not running renews no token, and a copy of Redis from
/// before the change would pass for the one after it.  A relay that serves
/// writes a new proof within one interval, maybe while the command runs, so
/// the end of this removes it again.
#[must_use = "hold it until the change is done"]
pub struct WithoutRestartWitness(Vec<tunnel_catalog::RestartWitness>);

impl Drop for WithoutRestartWitness {
    fn drop(&mut self) {
        for witness in &self.0 {
            if let Err(error) = witness.forget() {
                eprintln!("tunnel-relay: {}", still_there(witness, &error));
            }
        }
    }
}

fn still_there(witness: &tunnel_catalog::RestartWitness, error: &std::io::Error) -> String {
    format!(
        "could not remove {}: {error}. With it, a relay that starts would accept a Redis restored from before this change. Run this as the relay's user, or remove the file",
        witness.path().display()
    )
}

/// Remove the restart proof after a change that only a namespace without
/// anything to protect allows.
pub(crate) fn end_restart_witness(config: &ServeConfig) {
    drop(WithoutRestartWitness(
        config.redis_restart_witness().into_iter().collect(),
    ));
}

/// Remove the restart proof before a change.
///
/// # Errors
/// It is there and cannot be removed.  Change nothing then.
pub fn forget_restart_witness(config: &ServeConfig) -> Result<WithoutRestartWitness, StartupError> {
    if let Some(unused) = config.unused_restart_witness() {
        // Not this configuration's; `serve` insists on it.
        let _ = unused.forget();
    }
    let witness = config.redis_restart_witness();
    if let Some(witness) = &witness {
        witness
            .forget()
            .map_err(|error| format!("nothing was changed: {}", still_there(witness, &error)))?;
    }
    Ok(WithoutRestartWitness(witness.into_iter().collect()))
}

/// The catalog while a command changes it.
pub struct ChangingCatalog {
    catalog: RedisCatalog,
    _witness: WithoutRestartWitness,
}

impl ChangingCatalog {
    /// # Errors
    /// As [`forget_restart_witness`].
    pub fn new(catalog: RedisCatalog, config: &ServeConfig) -> Result<Self, StartupError> {
        Ok(Self {
            catalog,
            _witness: forget_restart_witness(config)?,
        })
    }
}

impl std::ops::Deref for ChangingCatalog {
    type Target = RedisCatalog;

    fn deref(&self) -> &RedisCatalog {
        &self.catalog
    }
}

/// Start an `[embedded]` relay from its configuration: the OIDC verifier,
/// the Redis catalog, the cluster membership bootstrap and the private peer
/// listener, and no public listener (task row E1-05).  The host serves
/// `relay.running.embedded()`.
///
/// # Errors
/// A configuration without `[embedded]`, or any startup failure.
pub async fn start_embedded(config: &ServeConfig) -> Result<ClusterRelay, StartupError> {
    start_embedded_with_credentials(config)
        .await
        .map(|(relay, _)| relay)
}

/// Start an embedded relay and give its trusted host a credential writer
/// bound to this instance's catalog and device trust roots. A later change
/// to the operator's configuration on disk cannot redirect this writer.
///
/// # Errors
/// As for [`start_embedded`].
pub async fn start_embedded_with_credentials(
    config: &ServeConfig,
) -> Result<(ClusterRelay, Arc<DeviceCredentials>), StartupError> {
    if config.embedded.is_none() {
        return Err("an embedded start requires the [embedded] table".into());
    }
    let caller_auth = caller_auth(config).await?;
    let catalog = Arc::new(open_catalog(config).await?);
    if config.redis_transport.is_some() {
        tracing::warn!("redis_transport is deprecated; all Redis lanes use redis-transport");
    }
    let device_ca_pem = fs::read(&config.device_tls_client_ca)?;
    let credentials_catalog = Arc::downgrade(&catalog);
    let mut relay = start_cluster(
        config,
        RelayOptions::new_with_caller_auth(caller_auth),
        catalog,
        ClusterListeners::Embedded {
            device_ca_pem: device_ca_pem.clone(),
        },
    )
    .await?;
    let credentials = Arc::new(DeviceCredentials::new(
        credentials_catalog,
        device_ca_pem,
        relay.shutdown_token(),
    ));
    relay.device_credentials = Some(Arc::clone(&credentials));
    Ok((relay, credentials))
}

/// Start an embedded cluster relay from caller-owned options, an already
/// connected Redis catalog, and a validated HTTP export set.
///
/// `options.caller_auth` supplies the normal caller policy. Fixed proxy mounts
/// may carry their own `CallerAuth` through
/// [`crate::HttpProxyMount::with_caller_auth`]. The normal cluster bootstrap,
/// membership verification, admission, readiness, peer runtime, and shutdown
/// lifecycle are shared with [`start_embedded_with_credentials`]. The
/// returned credential writer is bound to this catalog and device trust root
/// for host-owned registration after startup.
///
/// `config.http_forward` must be unset so the host-provided export set cannot
/// be silently replaced by a second configuration source.
///
/// # Errors
/// Refuses configurations without `[embedded]` and `[cluster]`, an
/// unprovisioned catalog, a conflicting `[http_forward]` table, or any
/// membership and relay startup failure.
pub async fn start_embedded_with_inputs(
    config: &ServeConfig,
    options: RelayOptions,
    catalog: Arc<RedisCatalog>,
    http_forward: HttpForwardExports,
) -> Result<(ClusterRelay, Arc<DeviceCredentials>), StartupError> {
    start_host_cluster(config, options, catalog, Some(http_forward), None).await
}

/// Start an embedded cluster with a connected catalog. Fixed HTTP exports
/// are optional. An explicit device CA replaces the configured CA file for
/// both proofs and credential updates. Do not derive it from request data.
/// Use [`start_embedded_with_inputs`] when the host needs the credential writer.
pub async fn start_embedded_cluster(
    config: &ServeConfig,
    options: RelayOptions,
    catalog: Arc<RedisCatalog>,
    http_forward: Option<HttpForwardExports>,
    device_ca: Option<&[u8]>,
) -> Result<ClusterRelay, StartupError> {
    start_host_cluster(config, options, catalog, http_forward, device_ca)
        .await
        .map(|(relay, _)| relay)
}

async fn start_host_cluster(
    config: &ServeConfig,
    options: RelayOptions,
    catalog: Arc<RedisCatalog>,
    http_forward: Option<HttpForwardExports>,
    device_ca: Option<&[u8]>,
) -> Result<(ClusterRelay, Arc<DeviceCredentials>), StartupError> {
    config.validate_embedded_inputs()?;
    validate_embedded_peer_tunnel_connector(config)?;
    validate_embedded_catalog(config, &catalog)?;
    if config.embedded.is_none() {
        return Err("an embedded start requires the [embedded] table".into());
    }
    if config.cluster.is_none() {
        return Err("an embedded start requires the [cluster] table".into());
    }
    if config.http_forward.is_some() {
        return Err("host-supplied HTTP exports cannot be combined with [http_forward]".into());
    }
    if let Some(exports) = &http_forward {
        validate_embedded_http_exports(exports)?;
    }
    if let Err(error) = catalog.ensure_provisioned().await {
        let failure = CatalogConnectionFailure::classify(&error);
        return Err(RedisConnectionError::CatalogConnectionFailed {
            stage: match failure {
                CatalogConnectionFailure::Unprovisioned => RedisConnectionStage::AuthorityIdentity,
                _ => RedisConnectionStage::AuthorityConnection,
            },
            lane: None,
            failure,
        }
        .into());
    }
    if config.redis_transport.is_some() {
        tracing::warn!("redis_transport is deprecated; all Redis lanes use redis-transport");
    }
    let device_ca_pem = match device_ca {
        Some(pem) => pem.to_vec(),
        None => fs::read(&config.device_tls_client_ca)?,
    };
    let credentials_catalog = Arc::downgrade(&catalog);
    let catalog_for_runtime: SharedCatalog = catalog.clone();
    let mut relay = start_cluster_inner(
        config,
        options,
        catalog_for_runtime,
        ClusterListeners::Embedded {
            device_ca_pem: device_ca_pem.clone(),
        },
        false,
        http_forward,
    )
    .await?;
    let credentials = Arc::new(DeviceCredentials::new(
        credentials_catalog,
        device_ca_pem,
        relay.shutdown_token(),
    ));
    relay.device_credentials = Some(Arc::clone(&credentials));
    Ok((relay, credentials))
}

fn validate_embedded_peer_tunnel_connector(config: &ServeConfig) -> Result<(), StartupError> {
    if config.embedded_peer_tunnel_connector.is_none() {
        return Ok(());
    }
    let cluster = config
        .cluster
        .as_ref()
        .ok_or("peer tunnel connectors require HTTP/2-only Redis membership")?;
    if config.embedded.is_none()
        || cluster.redis_membership.is_none()
        || cluster.peer_transport != [PeerCarrier::Http2]
        || cluster.accepted_peer_transports() != [PeerCarrier::Http2]
    {
        return Err("peer tunnel connectors require HTTP/2-only Redis membership".into());
    }
    Ok(())
}

fn validate_embedded_catalog(
    config: &ServeConfig,
    catalog: &RedisCatalog,
) -> Result<(), StartupError> {
    if catalog.namespace() != config.redis_namespace
        || catalog.deployment_incarnation() != Some(config.deployment_incarnation.as_str())
        || config
            .embedded_namespace_cluster
            .as_ref()
            .is_some_and(|policy| {
                catalog
                    .namespace_cluster_policy(&config.redis_url)
                    .is_none_or(|active| !active.same_policy(policy))
            })
        || config
            .redis_cluster
            .as_ref()
            .is_some_and(|policy| catalog.partition() != Some(policy.partition.as_str()))
    {
        return Err("the injected catalog does not match the embedded deployment".into());
    }
    Ok(())
}

fn validate_embedded_http_exports(exports: &HttpForwardExports) -> Result<(), StartupError> {
    let profiles = exports.profile_ids().collect::<Vec<_>>();
    if profiles.as_slice() != [tunnel_http_forward::proxy::PROFILE_ID]
        || !exports.has_fixed_mounts()
    {
        return Err(
            "embedded host exports require fixed mounts and only the http-proxy-v1 profile".into(),
        );
    }
    Ok(())
}

/// Start the M7 private peer path after constructing every trust input from
/// operator-provisioned files and a fresh checkpoint authority response.
///
/// This is the process boundary's work, shared by the `tunnel-relay`
/// executable and a host process that embeds the relay (task row E1-05): the
/// only place that reads private peer TLS keys and membership trust files.
/// The rest of the library receives already-authenticated TLS configs, an
/// empty-or-verified dynamic pin set, and a typed owner runtime.  Redis
/// records authorize peers only in explicit Redis membership mode. An unready runtime never
/// starts a listener or hands out a router.
pub async fn start_cluster(
    config: &ServeConfig,
    options: RelayOptions,
    catalog: SharedCatalog,
    listeners: ClusterListeners,
) -> Result<ClusterRelay, StartupError> {
    start_cluster_inner(config, options, catalog, listeners, false, None).await
}

impl crate::ServeFile {
    /// Use the shared cluster bootstrap with the device mode from this file.
    pub async fn start_cluster(
        &self,
        options: RelayOptions,
        catalog: SharedCatalog,
        listeners: ClusterListeners,
    ) -> Result<ClusterRelay, StartupError> {
        if self.device_quiet_tls() && matches!(&listeners, ClusterListeners::Embedded { .. }) {
            return Err("device_quiet_tls requires the relay's own device listener".into());
        }
        let mut options = options;
        options.idle_data_park_seconds = self.idle_data_park_seconds();
        start_cluster_inner(
            &self.config,
            options,
            catalog,
            listeners,
            self.device_quiet_tls(),
            None,
        )
        .await
    }
}

async fn start_cluster_inner(
    config: &ServeConfig,
    mut options: RelayOptions,
    catalog: SharedCatalog,
    listeners: ClusterListeners,
    device_quiet_tls: bool,
    http_forward: Option<HttpForwardExports>,
) -> Result<ClusterRelay, StartupError> {
    if http_forward.is_some() && !matches!(&listeners, ClusterListeners::Embedded { .. }) {
        return Err("host-supplied HTTP exports require an embedded relay".into());
    }
    let cluster = config
        .cluster
        .as_ref()
        .ok_or("cluster startup requested without cluster configuration")?;
    validate_embedded_peer_tunnel_connector(config)?;

    // ServeConfig::start_with_peer applies these fields too, but the owner
    // router and membership runtime must use the exact same fresh identity.
    options.node_id = config.node_id.clone();
    options.deployment_incarnation = config.deployment_incarnation.clone();
    let shutdown = options.shutdown.clone();

    let membership_config = MembershipRuntimeConfig::from_cluster_config(
        cluster,
        options.node_id.clone(),
        options.boot_id.clone(),
        options.deployment_incarnation.clone(),
    )?;
    let (peer_identity, peer_ca, membership, registry) = if let Some(redis) =
        &cluster.redis_membership
    {
        let registry =
            redis_peers::Registry::prepare(&catalog, redis.advertise, membership_config)?;
        (
            Arc::clone(&registry.identity),
            Vec::new(),
            Arc::clone(&registry.membership),
            Some(registry),
        )
    } else {
        let peer_cert = fs::read(&cluster.peer_tls_cert_chain)?;
        crate::certificate_expiry::observe(
            crate::certificate_expiry::ServingCertificate::Peer,
            &peer_cert,
        );
        let peer_key = fs::read(&cluster.peer_tls_private_key)?;
        let peer_ca = fs::read(&cluster.peer_tls_client_ca)?;
        let local_spki = first_certificate_spki(&peer_cert)?;

        let trusted_publishers = load_membership_publishers(cluster)?;
        let authority = crate::HttpsCheckpointAuthority::from_cluster_config(cluster)?;
        let membership_config = membership_config.with_local_spki_sha256(local_spki.to_hex())?;
        let state_path = cluster.membership_version_state_path.clone();
        let state_identity = MembershipVersionStateIdentity::new(
            &cluster.deployment_id,
            &config.deployment_incarnation,
            &config.node_id,
        )?;
        let authority: Arc<dyn crate::CheckpointAuthority> = Arc::new(authority);
        let membership_catalog = catalog.clone();
        let membership = tokio::task::spawn_blocking(move || {
            let store = MembershipVersionStateStore::open(state_path, state_identity)
                .map_err(crate::MembershipRuntimeError::Persistence)?;
            MembershipRuntime::new_with_store(
                membership_catalog,
                authority,
                membership_config,
                trusted_publishers,
                Arc::new(store),
            )
        })
        .await
        .map_err(|_| "membership state load task failed")??;

        let identity = RotatingPeerIdentity::from_pem_at_startup(&peer_cert, &peer_key)?;
        (identity, peer_ca, membership, None)
    };

    let pins = SharedPeerPins::empty();

    let mut peer_limits = PeerTransportLimits::default().with_timeouts(
        Duration::from_secs(cluster.peer_idle_timeout_seconds),
        Duration::from_secs(cluster.peer_drain_timeout_seconds),
    )?;
    if let Some(links) = cluster.peer_links {
        peer_limits = peer_limits.spreading_over(links);
    }
    if cluster.tolerated_unreachable_peers > 0 {
        // One lost relay costs its own devices alone, so it may be given up
        // before the liveness timeout.
        peer_limits = peer_limits.noticing_silence(PeerSilence::default());
    }
    peer_limits.congestion = match cluster.peer_congestion {
        MasqueCongestion::Cubic => PeerCongestion::Cubic,
        MasqueCongestion::Bbr => PeerCongestion::Bbr,
    };
    // One replaceable identity slot backs both directions, so a live
    // peer-key rotation (M8-C45) changes what new handshakes present without
    // a restart.  The private key stays in this process's memory.
    if !crate::relay_beacon::ROLLING_UPDATE {
        // E1-33: a departure marker this node's previous boot left is deleted
        // before the private peer endpoint is bound and before anything is
        // served, so no peer can read it beside this process.  Bounded; a relay
        // that cannot delete it does not start.
        crate::relay_beacon::clear_departure_marker_before_start(
            &catalog,
            &options.deployment_incarnation,
            &options.node_id,
        )
        .await?;
    }
    let accepted = cluster.accepted_peer_transports();
    #[cfg(feature = "http3")]
    let client_bind = std::net::SocketAddr::new(cluster.peer_bind.ip(), 0);
    #[cfg(feature = "http3")]
    let peer_server_endpoint = if accepted.contains(&PeerCarrier::Http3) {
        let mut peer_server_config = peer_identity.quinn_server_config(&peer_ca)?;
        peer_limits.apply_to_server_config(&mut peer_server_config)?;
        peer_endpoint(Some(peer_server_config), cluster.peer_bind)?
    } else {
        peer_endpoint(None, client_bind)?
    };
    let peer_tcp_listener = if accepted
        .iter()
        .any(|carrier| *carrier != PeerCarrier::Http3)
    {
        Some(PeerTcpListener::try_new(
            bind_peer_tcp(cluster.peer_bind).await?,
            match &registry {
                Some(redis) => peer_identity.tcp_server_config_with_peer_trust(&redis.trust)?,
                None => peer_identity.tcp_server_config(&peer_ca)?,
            },
            accepted,
        )?)
    } else {
        None
    };
    report_peer_transports(&cluster.peer_transport, accepted);
    #[cfg(feature = "http3")]
    let peer_client = {
        let mut endpoint = peer_endpoint(None, client_bind)?;
        if registry.is_none() {
            let mut client_config = peer_identity.quinn_client_config(&peer_ca)?;
            peer_limits.apply_to_client_config(&mut client_config)?;
            endpoint.set_default_client_config(client_config);
        }
        PeerClient::new_with_pin_provider(endpoint, pins.clone(), peer_limits.clone())?
    };
    #[cfg(not(feature = "http3"))]
    let peer_client = PeerClient::new_http2_with_pin_provider(
        pins.clone(),
        peer_limits.clone(),
        Some(cluster.peer_bind.ip()),
    )?;
    let peer_admission = Arc::new(peer_limits.default_bidirectional_admission_directory()?);
    let peer_client = peer_client
        .with_admission_directory(peer_admission)
        .with_local_identity(Arc::clone(&peer_identity))
        .with_carriers(
            &cluster.peer_transport,
            match &registry {
                Some(redis) => peer_identity.tcp_client_config_with_peer_trust(&redis.trust)?,
                None => peer_identity.tcp_client_config(&peer_ca)?,
            },
        )?;
    let peer_client = match &config.embedded_peer_tunnel_connector {
        Some(connector) => peer_client.with_peer_tunnel_connector(Arc::clone(connector)),
        None => peer_client,
    };
    let rekey = PeerRekey::new(
        Arc::clone(&peer_identity),
        Arc::clone(&membership),
        Some(peer_client.clone()),
        peer_ca.clone(),
        PeerRekeyConfig::from_cluster_config(cluster),
    );

    let local_identity = RelayIdentity::new(
        options.deployment_incarnation.clone(),
        options.node_id.clone(),
        options.boot_id.clone(),
    )?;
    let owner_router = Arc::new(OwnerRouter::new(catalog.clone(), local_identity)?);
    let bindings: Arc<dyn crate::PeerBindingProvider> = membership.clone();
    let peer_capacity = peer_limits
        .max_connections
        .min(peer_limits.max_streams_per_connection);
    let readiness = PeerReadiness::new(1)?.tolerating(cluster.tolerated_unreachable_peers);
    let peer_readiness = Arc::new(if config.embedded_peer_join_grace {
        readiness.with_join_grace()
    } else {
        readiness
    });
    if cluster.even_out_per_second != 0 {
        membership.track_settling(&peer_readiness);
    }
    // Relay liveness (E1-14): this process's own beacon, and the bounded
    // reads of its peers' beacons that let the route refresh excuse a peer
    // shared evidence says is gone.  Availability only: it is never an input
    // to membership, pins, routing or admission.
    let liveness = RelayLiveness::new(
        catalog.clone(),
        options.deployment_incarnation.clone(),
        options.node_id.clone(),
        options.boot_id.clone(),
        RelayBeaconTiming::default(),
    )?;
    let peer_runtime = Arc::new(
        PeerRuntime::new_with_readiness(
            peer_client,
            owner_router,
            bindings,
            options.node_id.clone(),
            options.boot_id.clone(),
            Arc::clone(&peer_readiness),
        )
        .with_relay_liveness(Arc::clone(&liveness)),
    );

    // `start` performs the nonce-bound bootstrap before spawning its joined
    // reconciliation task.  Refuse to bind any listener unless that first
    // pass reached Ready; an unready supervisor is useful for an explicit
    // operator restart but is unsafe for a serving process.
    let registration = match registry {
        Some(redis) => Some(redis.register(cluster, shutdown.clone()).await?),
        None => None,
    };
    let membership_handle = membership.start().await?;
    let membership_readiness = membership.readiness();
    if !matches!(&membership_readiness, MembershipReadiness::Ready) {
        membership_handle.cancel();
        let shutdown_result = membership_handle.shutdown().await;
        return Err(membership_bootstrap_refusal(
            &membership_readiness,
            shutdown_result.as_ref().err(),
        ));
    }
    if let Err(error) = publish_membership_pins(&membership, &pins) {
        membership_handle.cancel();
        let _ = membership_handle.shutdown().await;
        return Err(std::io::Error::other(error.to_string()).into());
    }
    if pins.snapshot().is_empty() {
        membership_handle.cancel();
        let _ = membership_handle.shutdown().await;
        return Err("cluster membership contains no approved peer keys".into());
    }
    peer_readiness
        .replace_required_routes(required_peer_routes(&membership, &config.node_id))
        .await?;

    // Membership changes revoke the dynamic SPKI snapshot immediately.  The
    // transport's pin watcher closes connections whose certificate is no
    // longer approved, while the admission token carried by each forwarded
    // stream handles same-pin record/deadline changes.  Do not clear the
    // entire readiness route set for one peer: unrelated owner routes remain
    // usable and every new request still performs its exact binding check.
    membership
        .set_invalidation_callback(Some(membership_pin_callback(&membership, pins.clone())))
        .await;
    let peer_listener = PeerListenerConfig {
        #[cfg(feature = "http3")]
        endpoint: peer_server_endpoint,
        tcp: peer_tcp_listener,
        pins: pins.clone(),
        limits: peer_limits,
    };
    let started = match listeners {
        ClusterListeners::Public {
            consumer_listener,
            device_listener,
            consumer_tls,
            device_tls,
        } => {
            config
                .start_on_with_peer(
                    options,
                    catalog,
                    tunnel_relay_engine::composition::PublicListeners::Sockets {
                        consumer_listener,
                        device_listener,
                        consumer_tls,
                        device_tls,
                        device_quiet_tls,
                    },
                    peer_listener,
                    Arc::clone(&peer_runtime),
                    None,
                )
                .await
        }
        ClusterListeners::Embedded { device_ca_pem } => {
            config
                .start_embedded_with_peer_and_http_forward(
                    options,
                    catalog,
                    peer_listener,
                    Arc::clone(&peer_runtime),
                    &device_ca_pem,
                    http_forward,
                )
                .await
        }
    };
    let running = match started {
        Ok(running) => running,
        Err(error) => {
            shutdown.cancel();
            membership_handle.cancel();
            let _ = membership_handle.shutdown().await;
            return Err(error.into());
        }
    };

    // The private peer listener is bound and answers authenticated probes
    // whatever this relay's own readiness is, so from here on the process
    // counts as alive to its peers: start the liveness beacon (E1-14).  It
    // is not started earlier because a process that has not bound its peer
    // listener owns nothing and cannot be reached by anyone; announcing it
    // would make every survivor fail closed on a start that may still be
    // refused (the equal-version restart fence, for one).  The beacon has its
    // own cancellation so it keeps refreshing through a graceful drain, and
    // a drop guard so a relay dropped without `shutdown` stops writing.
    let beacon_cancel = CancellationToken::new();
    let beacon_task = liveness.spawn_refresh(beacon_cancel.clone());
    let beacon_guard = beacon_cancel.drop_guard();

    // Private health requests can be served before outbound probes succeed.
    // Public admission remains unready until the first authenticated pass,
    // avoiding a startup dependency cycle between otherwise trusted relays.
    let retrying = Arc::clone(&peer_runtime).retry_lost_routes(shutdown.clone());
    let refreshing = peer_refresh_loop(
        Arc::clone(&membership),
        pins,
        Arc::clone(&peer_runtime),
        config.node_id.clone(),
        peer_capacity,
        Duration::from_secs(cluster.membership_reconcile_seconds),
        shutdown.clone(),
    );
    if cluster.even_out_per_second != 0 {
        running.readiness().track_settling();
    }
    let evening_out = even_out(
        running.handle().clone(),
        Arc::clone(&peer_runtime),
        cluster.even_out_per_second,
        shutdown.clone(),
    );
    let peer_task = tokio::spawn(async move {
        tokio::join!(refreshing, retrying, evening_out);
    });

    // A relay whose membership no longer entitles it to serve surrenders the
    // device ownership it holds, once confirmed: its served key retired
    // (M7-C181), its node removed or its record left below the checkpoint
    // minimum (M7-C182), or unready past the bound with Redis reachable
    // (M7-C184).
    let surrender_task = running.spawn_ownership_surrender(Arc::clone(&membership));
    let rekey_task = rekey.spawn(shutdown.clone());

    Ok(ClusterRelay {
        running,
        device_credentials: None,
        peer_runtime,
        peer_task,
        surrender_task,
        rekey_task,
        rekey,
        membership_runtime: Arc::clone(&membership),
        membership_handle,
        shutdown,
        leave: Duration::from_secs(cluster.leave_seconds),
        liveness,
        beacon_task,
        beacon_guard,
        registration,
    })
}

/// The start was refused because the cluster membership bootstrap did not
/// reach ready.  A typed cause, so a caller can tell this refusal from every
/// other startup failure by downcasting instead of reading the message: it is
/// the one a restarted relay meets until the membership authority publishes
/// its next round, and so the one worth retrying.  Its text is
/// [`membership_bootstrap_error`]'s, unchanged.
#[derive(Debug)]
pub struct MembershipBootstrapUnready(String);

impl std::fmt::Display for MembershipBootstrapUnready {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl Error for MembershipBootstrapUnready {}

/// What [`start_cluster`] fails with when the membership bootstrap did not
/// reach ready: [`membership_bootstrap_error`]'s text as a
/// [`MembershipBootstrapUnready`].
#[must_use]
pub fn membership_bootstrap_refusal(
    readiness: &MembershipReadiness,
    shutdown_error: Option<&MembershipRuntimeError>,
) -> StartupError {
    MembershipBootstrapUnready(membership_bootstrap_error(readiness, shutdown_error)).into()
}

/// The fixed-vocabulary diagnostic for a membership bootstrap that did not
/// reach ready.
#[must_use]
pub fn membership_bootstrap_error(
    readiness: &MembershipReadiness,
    shutdown_error: Option<&MembershipRuntimeError>,
) -> String {
    let (readiness_state, reason, category) = membership_readiness_code(readiness);
    let mut message = format!(
        "cluster membership bootstrap did not reach ready: readiness={readiness_state} reason={reason} category={category}"
    );
    if let Some(error) = shutdown_error {
        message.push_str(&format!(
            "; cleanup=membership_shutdown_failed reason={}",
            membership_shutdown_code(error)
        ));
    }
    message
}

/// `(state, reason, category)` words for a membership readiness.
#[must_use]
pub fn membership_readiness_code(
    readiness: &MembershipReadiness,
) -> (&'static str, &'static str, &'static str) {
    // The reason word is the library's `code()`, shared with the metrics
    // listener's `tunnel_relay_membership_readiness` label (M0-03), so the
    // bootstrap diagnostic and the scrape cannot name one cause two ways.
    match readiness {
        MembershipReadiness::Starting => ("starting", readiness.code(), "bootstrap"),
        MembershipReadiness::Ready => ("ready", readiness.code(), "bootstrap"),
        MembershipReadiness::Unready(reason) => (
            "unready",
            reason.code(),
            match reason {
                MembershipUnreadyReason::UnknownAuthority => "authority",
                MembershipUnreadyReason::CheckpointExpired => "checkpoint",
                MembershipUnreadyReason::CatalogUnavailable => "catalog",
                MembershipUnreadyReason::MembershipRejected
                | MembershipUnreadyReason::MissingLocalMembership
                | MembershipUnreadyReason::MissingLocalKey => "membership",
                MembershipUnreadyReason::PersistenceUnavailable => "persistence",
                MembershipUnreadyReason::Cancelled => "lifecycle",
            },
        ),
    }
}

fn membership_shutdown_code(error: &MembershipRuntimeError) -> &'static str {
    match error {
        MembershipRuntimeError::InvalidConfiguration => "invalid_configuration",
        MembershipRuntimeError::Authority(_) => "authority",
        MembershipRuntimeError::Source(_) => "source",
        MembershipRuntimeError::Membership(_) => "membership",
        MembershipRuntimeError::Persistence(_) => "persistence",
        MembershipRuntimeError::PersistenceTimeout => "persistence_timeout",
        MembershipRuntimeError::NotReady => "not_ready",
        MembershipRuntimeError::PeerRejected => "peer_rejected",
        MembershipRuntimeError::CheckpointExpired => "checkpoint_expired",
        MembershipRuntimeError::Cancelled => "cancelled",
        MembershipRuntimeError::Join => "join",
    }
}

/// The invalidation callback that republishes the pin set from `membership`.
///
/// It holds the runtime weakly.  The runtime's owning task keeps the callback
/// for as long as any runtime handle exists, so a callback holding the
/// runtime strongly kept that handle -- and with it the owning task, its
/// command channel and the durable version store with its lock -- alive
/// after every other handle was dropped (M6-C276).  A callback that outlives
/// the runtime has no membership left to publish from and withdraws every
/// pin, which is the fail-closed answer.
fn membership_pin_callback(
    membership: &Arc<MembershipRuntime>,
    pins: SharedPeerPins,
) -> PeerInvalidationCallback {
    let membership = Arc::downgrade(membership);
    Arc::new(move |_identity, _reason| {
        let published = match membership.upgrade() {
            Some(membership) => publish_membership_pins(&membership, &pins),
            None => Err("membership runtime is gone".into()),
        };
        if let Err(error) = published {
            tracing::warn!(?error, "membership pin publication failed closed");
            if let Some(membership) = membership.upgrade() {
                membership.interrupt_settling();
            }
            let _ = pins.replace(std::iter::empty::<SpkiSha256>());
        }
    })
}

/// Reconcile the transport's dynamic pins from verifier-filtered current
/// route targets. Any malformed digest or unready state publishes an empty
/// snapshot, which makes both peer directions fail closed.
fn publish_membership_pins(
    membership: &MembershipRuntime,
    pins: &SharedPeerPins,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    if !matches!(membership.readiness(), MembershipReadiness::Ready) {
        membership.interrupt_settling();
        pins.replace(std::iter::empty::<SpkiSha256>())?;
        return Ok(());
    }
    // Derive the pin set from current, verifier-filtered route targets rather
    // than the redacted diagnostic snapshot.  The latter intentionally keeps
    // bounded historical key metadata, so publishing it could retain an
    // expired/revoked SPKI in the transport trust set until the next full
    // candidate swap.  Route targets filter record/key windows at `now` and
    // are the same evidence used by readiness probes.
    let mut digests = Vec::new();
    for target in membership.verified_peer_route_targets() {
        for digest in target.approved_spki_sha256() {
            let bytes = decode_hex_digest(digest).ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "invalid membership SPKI digest",
                )
            })?;
            digests.push(SpkiSha256::from_bytes(bytes));
        }
    }
    if digests.is_empty() {
        membership.interrupt_settling();
    }
    pins.replace(digests)?;
    Ok(())
}

fn required_peer_routes(
    membership: &MembershipRuntime,
    local_node_id: &str,
) -> Vec<PeerRouteTarget> {
    membership
        .verified_peer_route_targets()
        .into_iter()
        .filter(|target| target.node_id() != local_node_id)
        .collect()
}

/// Tell the other relays how many exits this one holds, and let some go while
/// it holds far more than they do (task row M7-C269).
async fn even_out(
    handle: crate::RelayHandle,
    peer: Arc<PeerRuntime>,
    per_second: u32,
    shutdown: CancellationToken,
) {
    if per_second == 0 {
        return;
    }
    let mut even = EvenOut::new(per_second);
    loop {
        // Count from the last completed batch. A delayed actor cannot cause
        // multiple batches to catch up in the same second.
        tokio::select! {
            biased;
            () = shutdown.cancelled() => break,
            () = peer.stops() => break,
            () = tokio::time::sleep(LOOK) => {}
        }
        let sampled = std::time::Instant::now();
        let peers = peer.peer_loads().unwrap_or_default();
        let period = peers.ready_period;
        let ready = peer.ready_for_load();
        // Start settling after sampling the checks. The actor's guard
        // still measures its deadline from before any of this work.
        let most = even.may_go_for(std::time::Instant::now(), ready, &peers);
        let check = peer.release_check(peers, sampled, shutdown.clone());
        let release = handle.let_some_go(most as usize, even.keep(), check);
        let result = tokio::select! {
            biased;
            () = shutdown.cancelled() => break,
            () = peer.stops() => break,
            result = tokio::time::timeout(LOOK, release) => result,
        };
        match result {
            Ok(Some((held, gone))) => {
                even.went(held, gone);
                peer.set_load(
                    even.load(std::time::Instant::now())
                        .map(|load| (load, period)),
                );
            }
            Ok(None) => break,
            Err(_) => {
                // The actor may already have acted. Discard the budget and
                // wait for fresh counts and another full settling interval.
                peer.set_load(None);
                even = EvenOut::new(per_second);
            }
        }
    }
    peer.set_load(None);
}

async fn peer_refresh_loop(
    membership: Arc<MembershipRuntime>,
    pins: SharedPeerPins,
    peer: Arc<PeerRuntime>,
    local_node_id: String,
    configured_capacity: usize,
    interval: Duration,
    shutdown: CancellationToken,
) {
    let mut ticker = tokio::time::interval(interval.min(Duration::from_secs(5)));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // E1-43: readiness is held false from the moment signed membership stops
    // matching the installed route evidence, so the pass that installs and
    // probes the new set runs on that publication and not up to a tick later.
    let mut changes = membership.changes();
    let mut changes_open = true;
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => break,
            changed = changes.changed(), if changes_open => {
                changes_open = changed;
                if !changed
                    || !matches!(membership.readiness(), MembershipReadiness::Ready)
                    || peer.route_evidence_current()
                {
                    // Nothing a pass would change before the next tick.  A
                    // pass leaves the evidence current whatever its probes
                    // find, so one publication starts at most one pass here.
                    continue;
                }
            }
            _ = ticker.tick() => {}
        }
        // One refresh pass.
        {
            if let Err(error) = publish_membership_pins(&membership, &pins) {
                tracing::warn!(?error, "membership pin refresh failed closed");
                membership.interrupt_settling();
                let _ = pins.replace(std::iter::empty::<SpkiSha256>());
            }
            if let Err(error) = peer.refresh_peer_pins().await {
                tracing::warn!(?error, "stale peer pin connection cleanup failed");
            }
            if pins.snapshot().is_empty() {
                // No current signed peer key material could be published,
                // so there is no trust evidence for any peer at all.
                peer.withdraw_peer_trust().await;
                continue;
            }
            if !matches!(membership.readiness(), MembershipReadiness::Ready) {
                // This relay's own cluster prerequisites are unmet, so
                // readiness and admission fail closed. The verified route
                // and pin set stays installed so an authenticated peer's
                // bounded reachability probe is still answered; otherwise
                // two relays wait on each other and neither converges.
                peer.withdraw_peer_readiness().await;
                continue;
            }
            // The configured ceiling supplies the global capacity floor;
            // every successful route probe separately proves an actual
            // HTTP/3 request slot and response path for that destination.
            peer.set_peer_capacity(configured_capacity).await;
            let targets = required_peer_routes(&membership, &local_node_id);
            tokio::select! {
                _ = shutdown.cancelled() => break,
                result = peer.refresh_required_routes(targets) => {
                    if let Err(error) = result {
                        tracing::warn!(%error, peer_transport = %peer.peer_transports(), "authenticated peer readiness probe failed");
                    }
                }
            }
        }
    }
}

fn first_certificate_spki(certificate_pem: &[u8]) -> Result<SpkiSha256, StartupError> {
    let mut reader = Cursor::new(certificate_pem);
    let certificate = tunnel_transport::pem::certs(&mut reader)
        .next()
        .ok_or("peer certificate chain is empty")??;
    Ok(spki_sha256_from_der(certificate.as_ref())?)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MembershipTrustDocument {
    keys: Vec<MembershipTrustKey>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MembershipTrustKey {
    key_id: String,
    public_key: String,
}

fn load_membership_publishers(
    cluster: &crate::ClusterConfig,
) -> Result<Vec<TrustedPublisherKey>, StartupError> {
    let mut publishers = Vec::new();
    if let Some(path) = &cluster.membership_signer_trust_path {
        let bytes = fs::read(path)?;
        if bytes.len() > tunnel_cluster::membership::MAX_RECORD_BYTES {
            return Err("membership signer trust document is too large".into());
        }
        let document: MembershipTrustDocument = serde_json::from_slice(&bytes)?;
        if document.keys.is_empty()
            || document.keys.len() > tunnel_cluster::membership::MAX_AUTHORIZED_NODES
        {
            return Err("membership signer trust document has an invalid key count".into());
        }
        for key in document.keys {
            let public_key = decode_public_key(key.public_key.as_bytes())?;
            publishers.push(TrustedPublisherKey::new(key.key_id, public_key)?);
        }
    }
    // A direct public-key file is intentionally only accepted when its key ID
    // is explicit.  If a named trust document was supplied, the legacy direct
    // path is ignored so a placeholder cannot silently become authority.
    if cluster.membership_signer_trust_path.is_none()
        && let (Some(path), Some(key_id)) = (
            &cluster.membership_signer_public_key_path,
            cluster.membership_signer_key_id.as_deref(),
        )
    {
        let bytes = fs::read(path)?;
        publishers.push(TrustedPublisherKey::new(
            key_id,
            decode_public_key(&bytes)?,
        )?);
    }
    if publishers.is_empty() {
        return Err("no membership signer public keys were configured".into());
    }
    Ok(publishers)
}

fn decode_public_key(bytes: &[u8]) -> Result<[u8; 32], StartupError> {
    if bytes.len() == 32 {
        let mut key = [0_u8; 32];
        key.copy_from_slice(bytes);
        return Ok(key);
    }
    let text = std::str::from_utf8(bytes)?.trim();
    if text.len() == 64 {
        return decode_hex_digest(text).ok_or_else(|| "invalid public-key hex".into());
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(text)
        .map_err(|_| "public key must be raw, lower-case hex, or URL-safe base64")?;
    if decoded.len() != 32 {
        return Err("decoded membership public key must contain 32 bytes".into());
    }
    let mut key = [0_u8; 32];
    key.copy_from_slice(&decoded);
    Ok(key)
}

pub(crate) fn decode_hex_digest(value: &str) -> Option<[u8; 32]> {
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let mut bytes = [0_u8; 32];
    for (index, pair) in value.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let high = hex_nibble(pair[0])?;
        let low = hex_nibble(pair[1])?;
        bytes[index] = (high << 4) | low;
    }
    Some(bytes)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Weak};

    use tunnel_catalog::{CallerAuth, CallerAuthLimits};
    use tunnel_cluster::membership::PrivateEndpointPolicy;

    use super::*;
    use crate::membership_runtime::{
        CheckpointAuthority, CheckpointAuthorityError, CheckpointRequest, CheckpointResponse,
        MembershipFuture, PeerIdentity, PeerInvalidationReason, StaticMembershipSource,
    };

    struct RefusingAuthority;

    impl CheckpointAuthority for RefusingAuthority {
        fn fetch_checkpoint<'a>(
            &'a self,
            _request: CheckpointRequest,
        ) -> MembershipFuture<'a, Result<CheckpointResponse, CheckpointAuthorityError>> {
            Box::pin(async { Err(CheckpointAuthorityError::Cancelled) })
        }
    }

    fn synthetic_runtime() -> Arc<MembershipRuntime> {
        let config = MembershipRuntimeConfig::new(
            "callback-deployment",
            "callback-incarnation",
            "relay-a",
            "boot-a",
            PrivateEndpointPolicy::private_ip_only(),
            Duration::from_secs(60),
            Duration::from_secs(20),
            Duration::from_secs(5),
            Duration::from_secs(2),
            Duration::from_secs(1),
        )
        .expect("synthetic runtime config");
        MembershipRuntime::with_source(
            Arc::new(StaticMembershipSource::new(Vec::new()).expect("empty source")),
            Arc::new(RefusingAuthority),
            config,
            [TrustedPublisherKey::new("callback-publisher", [0x11; 32]).expect("publisher")],
        )
        .expect("synthetic runtime")
    }

    #[test]
    fn embedded_host_exports_need_fixed_proxy_mounts() {
        assert!(validate_embedded_http_exports(&HttpForwardExports::new()).is_err());

        let proxy_export = || {
            let policies = tunnel_http_forward::proxy::policies(
                tunnel_http_forward::proxy::DEFAULT_REQUEST_BYTES,
                tunnel_http_forward::proxy::DEFAULT_RESPONSE_BYTES,
            )
            .expect("bounded HTTP proxy profile");
            crate::HttpForwardExport::new(
                Arc::new(policies),
                tunnel_http_bridge::BridgeConfig::default(),
            )
        };
        let proxy = HttpForwardExports::new()
            .with_profile(tunnel_http_forward::proxy::PROFILE_ID, proxy_export())
            .expect("HTTP proxy profile");
        assert!(validate_embedded_http_exports(&proxy).is_err());

        let caller_auth = Arc::new(
            CallerAuth::deny_by_default(
                CallerAuthLimits::new(8, Duration::from_secs(1)).expect("bounded auth limits"),
            )
            .expect("caller policy"),
        );
        let mount = crate::HttpProxyMount::new(
            "/internal/services/",
            uuid::Uuid::from_u128(1),
            uuid::Uuid::from_u128(2),
        )
        .expect("fixed path and target")
        .with_caller_auth(caller_auth);
        let fixed = proxy
            .clone()
            .with_proxy_mount(mount)
            .expect("fixed proxy mount");
        validate_embedded_http_exports(&fixed).expect("one fixed proxy route set");

        let mixed = proxy
            .with_profile("other-profile", proxy_export())
            .expect("second profile is accepted by the general export builder");
        assert!(validate_embedded_http_exports(&mixed).is_err());
    }

    /// M6-C276 (3): the pin callback is held by the runtime's owning task for
    /// as long as a runtime handle exists, so it must not be one itself.
    #[tokio::test]
    async fn the_pin_callback_does_not_keep_the_membership_runtime_alive() {
        let runtime = synthetic_runtime();
        let observer: Weak<MembershipRuntime> = Arc::downgrade(&runtime);
        // The only copy of the callback is the one the owning task holds.
        runtime
            .set_invalidation_callback(Some(membership_pin_callback(
                &runtime,
                SharedPeerPins::empty(),
            )))
            .await;
        // Control: the runtime is alive while this test holds it.
        assert!(observer.upgrade().is_some());

        drop(runtime);
        assert!(
            observer.upgrade().is_none(),
            "the installed pin callback kept the membership runtime alive after its last handle was dropped"
        );
    }

    /// A callback that outlives its runtime withdraws every pin.
    #[tokio::test]
    async fn the_pin_callback_withdraws_every_pin_once_the_runtime_is_gone() {
        let runtime = synthetic_runtime();
        let pins = SharedPeerPins::empty();
        let callback = membership_pin_callback(&runtime, pins.clone());
        drop(runtime);
        pins.replace([SpkiSha256::from_bytes([0x22; 32])])
            .expect("one synthetic pin");
        assert!(!pins.snapshot().is_empty());
        callback(
            PeerIdentity::new("relay-b", "boot-b", "synthetic-spki"),
            PeerInvalidationReason::MembershipChanged,
        );
        assert!(pins.snapshot().is_empty());
    }

    /// A start refused because membership is not ready is a typed cause a
    /// caller can downcast to (the addon gives it the stable code
    /// `MEMBERSHIP_NOT_READY`), and its text is the diagnostic unchanged.
    #[test]
    fn a_membership_bootstrap_refusal_is_a_typed_cause_with_the_same_text() {
        let readiness = MembershipReadiness::Unready(MembershipUnreadyReason::CheckpointExpired);
        let error = membership_bootstrap_refusal(&readiness, None);
        assert!(
            error.downcast_ref::<MembershipBootstrapUnready>().is_some(),
            "the refusal is not a MembershipBootstrapUnready: {error}"
        );
        assert_eq!(
            error.to_string(),
            membership_bootstrap_error(&readiness, None)
        );
        assert!(
            error
                .to_string()
                .starts_with("cluster membership bootstrap did not reach ready: readiness=unready")
        );
        // Another startup failure is not one.
        let other: StartupError = "cluster membership contains no approved peer keys".into();
        assert!(other.downcast_ref::<MembershipBootstrapUnready>().is_none());
    }

    /// **E1-49.** A peer port another socket holds refuses the start, and
    /// the refusal names the peer listener and its configuration key beside
    /// the operating system's reason.  It also pins that the bind takes no
    /// address reuse: a second bind of a held port must fail, on every
    /// platform, or two relays could share one peer port.
    #[cfg(feature = "http3")]
    #[test]
    fn an_occupied_peer_port_is_refused_and_the_error_names_the_peer_listener() {
        let held = std::net::UdpSocket::bind(("127.0.0.1", 0)).expect("a free UDP port");
        let address = held.local_addr().expect("its address");

        let error = bind_peer_socket(address).expect_err("the held port was bound a second time");
        let message = error.to_string();
        assert!(
            message.contains("cluster peer listener") && message.contains("[cluster].peer_bind"),
            "E1-49: the refusal does not say which socket was refused: {message}"
        );
        let lower = message.to_ascii_lowercase();
        assert!(
            lower.contains("address already in use")
                || lower.contains("os error 48")
                || lower.contains("os error 98"),
            "the operating system's reason was lost: {message}"
        );
        assert!(
            !message.contains(&address.port().to_string()),
            "the address was echoed: {message}"
        );

        // The port of a socket that is gone is free at once: no reuse option
        // is needed to restart right after a stop or a kill.
        drop(held);
        let rebound = bind_peer_socket(address).expect("the freed port binds at once");
        assert_eq!(rebound.local_addr().expect("address"), address);
    }
}
