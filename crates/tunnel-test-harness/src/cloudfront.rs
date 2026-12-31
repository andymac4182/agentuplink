//! Bounded local CloudFront-origin acceptance coverage.
//!
//! The fixture has two distinct TLS legs.  A synthetic edge terminates the
//! device certificate, then dials the relay with a separately issued origin
//! client certificate.  The edge forwards the viewer certificate using the
//! RFC 9440 structured-field representation.  The relay authenticates the
//! origin SPKI before HTTP, verifies the viewer chain for every upgrade, and
//! then runs the ordinary device admission and M2 data path.

use crate::{Harness, HarnessError, HarnessOptions, OidcTokenOptions, Result};
use futures_util::{SinkExt, StreamExt};
use http::StatusCode;
use rustls::{ClientConfig, RootCertStore, pki_types::CertificateDer};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::{collections::BTreeMap, fs, net::SocketAddr, sync::Arc, time::Duration};
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::{JoinHandle, JoinSet},
    time::{Instant, sleep, timeout},
};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_tungstenite::{
    Connector, MaybeTlsStream, WebSocketStream, connect_async_tls_with_config,
    tungstenite::{Message, client::IntoClientRequest, http::HeaderValue},
};
use tokio_util::sync::CancellationToken;
use tunnel_catalog::SharedCatalog;
use tunnel_core::RotationConfig;
use tunnel_exit_node::{
    ConnectOptions, DeviceAuth, GatewayCredential, GatewayCredentialFuture,
    GatewayCredentialProvider, GatewayHandshakeRequest, GatewaySocketRole, LocalExport,
    LocalExportKind,
};
use tunnel_relay::{
    CloudFrontOptions, ListenerSocketOptions, Relay, RelayOptions, RunningRelay,
    ViewerCertificateFormat,
};
use tunnel_transport::SpkiSha256;
use uuid::Uuid;

const STARTUP_TIMEOUT: Duration = Duration::from_secs(30);
const SCENARIO_TIMEOUT: Duration = Duration::from_secs(120);
const CLEANUP_TIMEOUT: Duration = Duration::from_secs(30);
const IO_TIMEOUT: Duration = Duration::from_secs(10);
const ROTATION_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_REQUEST_HEAD_BYTES: usize = 64 * 1024;
const MAX_RECORD_BYTES: usize = 64 * 1024;
const MAX_CANARY_BYTES: usize = 256;
/// Bound concurrent synthetic edge connections so a negative probe cannot
/// leave an unbounded task set behind during a failed handshake.
const MAX_PROXY_CONNECTIONS: usize = 8;
const ECHO_SUBPROTOCOL: &str = "agent-tunnel.echo.v1";

type ConsumerSocket = WebSocketStream<MaybeTlsStream<TcpStream>>;

/// Run the local CloudFront-origin acceptance gate.
///
/// The gate uses only loopback listeners, synthetic Redis authority, fixture
/// certificates and bounded echo records.  It deliberately exercises a real
/// `tunnel-exit-node` control/data pair, including one accelerated M2 data
/// rotation, rather than calling a relay handler directly.
pub async fn verify() -> Result<()> {
    let rotation = RotationConfig {
        interval_seconds: 3,
        handshake_timeout_seconds: 1,
        overlap_seconds: 2,
    };
    let options = HarnessOptions::from_env()?.rotation(rotation.clone());
    let harness = timeout(STARTUP_TIMEOUT, Harness::start(options))
        .await
        .map_err(|_| HarnessError::Timeout("CloudFront harness startup timed out".to_owned()))??;

    let result = timeout(SCENARIO_TIMEOUT, run_scenario(&harness, rotation)).await;
    let result = match result {
        Ok(result) => result,
        Err(_) => Err(HarnessError::Timeout(
            "CloudFront acceptance exceeded its bounded scenario timeout".to_owned(),
        )),
    };
    let cleanup = timeout(CLEANUP_TIMEOUT, harness.shutdown()).await;
    let cleanup = match cleanup {
        Ok(result) => result,
        Err(_) => Err(HarnessError::Timeout(
            "CloudFront harness cleanup exceeded its bounded timeout".to_owned(),
        )),
    };
    match (result, cleanup) {
        (Ok(()), Ok(())) => {
            println!(
                "CloudFront acceptance passed: origin_mtls=true viewer_headers=true control_data=true rotation=true missing_header=true malformed_header=true untrusted_viewer=true wrong_origin_pin=true direct_headers_rejected=true"
            );
            Ok(())
        }
        (Err(error), Ok(())) => Err(error),
        (Ok(()), Err(error)) => Err(error),
        (Err(error), Err(cleanup)) => Err(HarnessError::Process(format!(
            "{error}; CloudFront harness cleanup also failed: {cleanup}"
        ))),
    }
}

async fn run_scenario(harness: &crate::RunningHarness, rotation: RotationConfig) -> Result<()> {
    let device =
        harness.topology.devices_a.first().ok_or_else(|| {
            HarnessError::InvalidInput("CloudFront fixture has no device".to_owned())
        })?;
    let service_id = *harness
        .topology
        .service_ids
        .get(&device.id)
        .ok_or_else(|| {
            HarnessError::InvalidInput("CloudFront device has no echo service".to_owned())
        })?;
    let canary = format!("cloudfront-echo:{device_id}", device_id = device.id);
    if canary.len() > MAX_CANARY_BYTES {
        return Err(HarnessError::InvalidInput(
            "CloudFront device canary exceeds its bounded size".to_owned(),
        ));
    }
    crate::c11_capture::record_payload_sentinel(canary.as_bytes())?;

    let origin_server = harness.pki.issue_server("cloudfront-origin")?;
    let origin_client = harness.pki.issue_peer("cloudfront-origin-client")?;
    let origin_pin = tunnel_transport::spki_sha256_from_der(&origin_client.certificate_der)
        .map_err(|error| HarnessError::Pki(format!("CloudFront origin SPKI: {error}")))?;
    let origin_client_chain = chain(
        &origin_client.certificate_pem,
        &harness.pki.peer_ca.certificate_pem,
    );
    let origin = TestOrigin {
        server: &origin_server,
        client_chain: &origin_client_chain,
        client_key: &origin_client.private_key_pem,
        pin: origin_pin,
    };
    let valid_header = rfc9440_field(&device.certificate.certificate_der);
    crate::c11_capture::record_sentinel("credential", valid_header.as_bytes())?;

    // A valid edge path is the only path allowed to reach the ordinary device
    // router.  The router then checks the viewer certificate against the
    // enrolled catalog identity and the data ticket binds the same identity.
    run_valid_flow(harness, &rotation, device.id, service_id, &canary, origin).await?;

    // Header absence, malformed structured fields and an enrolled-identity
    // mismatch all reach the origin TLS leg but fail before device admission.
    run_header_negative(harness, origin, HeaderMode::Missing).await?;
    run_header_negative(harness, origin, HeaderMode::Malformed).await?;
    // Use a peer-CA leaf for the malformed-identity case.  A second enrolled
    // device certificate is valid viewer evidence and is intentionally
    // allowed through the HTTP upgrade; ownership is then rejected by the
    // post-upgrade HELLO path rather than by this bounded header probe.
    run_header_negative(
        harness,
        origin,
        HeaderMode::Override(Arc::from(origin_client.certificate_der.as_slice())),
    )
    .await?;

    // CloudFront may accept an absent viewer certificate and may pass through
    // a certificate from a second issuer.  Both cases must reach the real
    // pinned origin and receive the relay's explicit viewer-admission 403.
    run_viewer_refusal(harness, origin).await?;

    // The origin client certificate is authenticated by a separate CA and a
    // pinned SPKI.  A CA-valid but unpinned edge is still refused before HTTP.
    run_wrong_pin(
        harness,
        TestOrigin {
            pin: SpkiSha256::from_bytes([0x5a; 32]),
            ..origin
        },
        &device.certificate.certificate_der,
    )
    .await?;

    // A direct origin client connection has the right mTLS origin identity but
    // no viewer headers.  It must not be mistaken for an enrolled device.
    verify_direct_origin_rejected(origin, harness).await
}

#[derive(Clone, Copy)]
struct TestOrigin<'a> {
    server: &'a crate::CertificateMaterial,
    client_chain: &'a str,
    client_key: &'a str,
    pin: SpkiSha256,
}

async fn run_valid_flow(
    harness: &crate::RunningHarness,
    rotation: &RotationConfig,
    device_id: Uuid,
    service_id: Uuid,
    canary: &str,
    origin: TestOrigin<'_>,
) -> Result<()> {
    let relay = start_synthetic_relay(harness, origin.server, origin.pin).await?;
    let proxy = SyntheticCloudFront::open(
        harness,
        relay.device_addr,
        origin.client_chain,
        origin.client_key,
    )
    .await?;
    let result = timeout(
        SCENARIO_TIMEOUT,
        run_connected_flow(
            harness,
            rotation,
            device_id,
            service_id,
            canary,
            (proxy.local_addr(), relay.consumer_addr),
            (DeviceAuth::Mtls, None),
        ),
    )
    .await
    .map_err(|_| HarnessError::Timeout("CloudFront control/data flow timed out".to_owned()))?;
    let proxy_cleanup = timeout(CLEANUP_TIMEOUT, proxy.shutdown()).await;
    let proxy_cleanup = match proxy_cleanup {
        Ok(result) => result,
        Err(_) => Err(HarnessError::Timeout(
            "CloudFront edge cleanup timed out".to_owned(),
        )),
    };
    let relay_cleanup = timeout(
        CLEANUP_TIMEOUT,
        shutdown_relay(relay, "CloudFront origin relay shutdown"),
    )
    .await;
    let relay_cleanup = match relay_cleanup {
        Ok(result) => result,
        Err(_) => Err(HarnessError::Timeout(
            "CloudFront origin relay cleanup timed out".to_owned(),
        )),
    };
    combine_results(result, proxy_cleanup, relay_cleanup)
}

pub(crate) async fn run_connected_flow(
    harness: &crate::RunningHarness,
    rotation: &RotationConfig,
    device_id: Uuid,
    service_id: Uuid,
    canary: &str,
    (proxy_addr, consumer_addr): (SocketAddr, SocketAddr),
    (device_auth, gateway_credential_provider): (
        DeviceAuth,
        Option<Arc<dyn GatewayCredentialProvider>>,
    ),
) -> Result<()> {
    let mut profile = write_client_profile(
        harness,
        device_id,
        service_id,
        canary,
        proxy_addr,
        rotation.clone(),
    )?;
    profile.config.connection.device_auth = device_auth;
    let cancellation = CancellationToken::new();
    let mut extensions = tunnel_exit_node::ClientExtensions::default();
    if let Some(provider) = gateway_credential_provider {
        extensions = extensions.with_gateway_credential_provider(provider);
    }
    let mut handle = timeout(
        STARTUP_TIMEOUT,
        tunnel_exit_node::connect_with_extensions(
            ConnectOptions {
                config: profile.config.clone(),
                cancellation: cancellation.clone(),
            },
            extensions,
        ),
    )
    .await
    .map_err(|_| HarnessError::Timeout("CloudFront device connect timed out".to_owned()))?
    .map_err(|error| HarnessError::Process(format!("CloudFront device connect failed: {error}")))?;
    timeout(STARTUP_TIMEOUT, handle.wait_ready())
        .await
        .map_err(|_| HarnessError::Timeout("CloudFront device readiness timed out".to_owned()))?
        .map_err(|error| HarnessError::Process(format!("CloudFront device not ready: {error}")))?;

    let token = harness.oidc.issue_with(
        &harness.topology.consumers_a[0].name,
        OidcTokenOptions {
            expires_in: SCENARIO_TIMEOUT + Duration::from_secs(30),
            ..OidcTokenOptions::default()
        },
    )?;
    let mut stream = open_consumer_stream(
        consumer_addr,
        &harness.pki.server_ca.certificate_der,
        &token,
        device_id,
        service_id,
    )
    .await?;

    let before = format!("cloudfront-before:{device_id}").into_bytes();
    stream.round_trip(&before, canary.as_bytes()).await?;
    let initial = handle.status_snapshot();
    let initial_generation = initial.active_generation.ok_or_else(|| {
        HarnessError::Process("CloudFront device had no active generation".to_owned())
    })?;
    // A retained recovery advances the generation on this same session too.
    // This clean-path check requires a rotation after the first round trip.
    let rotated = |status: &tunnel_exit_node::ConnectionStatus| {
        status.rotations_completed > initial.rotations_completed
            && status.recoveries_completed == initial.recoveries_completed
            && status
                .active_generation
                .is_some_and(|generation| generation > initial_generation)
    };
    let deadline = Instant::now() + ROTATION_TIMEOUT;
    loop {
        let status = handle.status_snapshot();
        if rotated(&status) {
            break;
        }
        if Instant::now() >= deadline {
            return Err(HarnessError::Timeout(
                "CloudFront device did not complete one real data rotation".to_owned(),
            ));
        }
        sleep(Duration::from_millis(100)).await;
    }
    let after = format!("cloudfront-after:{device_id}").into_bytes();
    stream.round_trip(&after, canary.as_bytes()).await?;

    let settle_deadline = Instant::now() + ROTATION_TIMEOUT;
    let status = loop {
        let status = handle.status_snapshot();
        if rotated(&status) && status.replay_frames == 0 && status.replay_bytes == 0 {
            break status;
        }
        if Instant::now() >= settle_deadline {
            return Err(HarnessError::Process(format!(
                "CloudFront rotation evidence was incomplete: rotations_completed={} recoveries_completed={} active_generation={:?} initial_generation={} replay_frames={} replay_bytes={} queue_frames={} queue_bytes={} drain_fences={} drain_acks={}",
                status.rotations_completed,
                status.recoveries_completed,
                status.active_generation,
                initial_generation,
                status.replay_frames,
                status.replay_bytes,
                status.queue_frames,
                status.queue_bytes,
                status.drain_fences,
                status.drain_acks,
            )));
        }
        sleep(Duration::from_millis(100)).await;
    };
    let snapshot = format!(
        "phase={} generation={:?} rotations={} streams={} replay_frames={} replay_bytes={}",
        status.phase,
        status.active_generation,
        status.rotations_completed,
        status.streams,
        status.replay_frames,
        status.replay_bytes,
    );
    crate::c11_capture::record_snapshot("cloudfront", snapshot.as_bytes())?;
    let stream_result = stream.close().await;
    let stop_result = timeout(STARTUP_TIMEOUT, handle.stop())
        .await
        .map_err(|_| HarnessError::Timeout("CloudFront device shutdown timed out".to_owned()))?
        .map_err(|error| HarnessError::Process(format!("CloudFront device shutdown: {error}")));
    match (stream_result, stop_result) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(error), Ok(())) | (Ok(()), Err(error)) => Err(error),
        (Err(error), Err(stop)) => Err(HarnessError::Process(format!(
            "{error}; device shutdown: {stop}"
        ))),
    }
}

async fn run_header_negative(
    harness: &crate::RunningHarness,
    origin: TestOrigin<'_>,
    mode: HeaderMode,
) -> Result<()> {
    let relay = start_relay(harness, origin.server, origin.pin).await?;
    let proxy = start_proxy(
        harness,
        relay.device_addr,
        origin.client_chain,
        origin.client_key,
        mode,
    )
    .await?;
    let tls = tunnel_transport::load_client_config_from_pem_with_alpn(
        harness.topology.devices_a[0]
            .certificate
            .certificate_pem
            .as_bytes(),
        harness.topology.devices_a[0]
            .certificate
            .private_key_pem
            .as_bytes(),
        harness.pki.server_ca.certificate_pem.as_bytes(),
        &[b"http/1.1"],
    )
    .map_err(|error| HarnessError::Pki(format!("CloudFront negative viewer TLS: {error}")))?;
    let result = probe_rejected(
        proxy.local_addr(),
        tls,
        true,
        None,
        Some(StatusCode::FORBIDDEN),
    )
    .await;
    let proxy_cleanup = proxy.shutdown().await;
    let relay_cleanup = shutdown_relay(relay, "CloudFront negative relay shutdown").await;
    combine_results(result, proxy_cleanup, relay_cleanup)
}

async fn run_viewer_refusal(harness: &crate::RunningHarness, origin: TestOrigin<'_>) -> Result<()> {
    // The synthetic edge deliberately permits an anonymous viewer TLS
    // handshake.  The relay must still reject the forwarded request because
    // no viewer certificate was supplied in the CloudFront headers.
    let relay = start_relay(harness, origin.server, origin.pin).await?;
    let proxy = start_proxy_with_viewer_ca(
        harness,
        relay.device_addr,
        origin.client_chain,
        origin.client_key,
        HeaderMode::Missing,
        harness.pki.device_ca.certificate_pem.as_bytes(),
        ViewerCertificateFormat::CloudFront,
    )
    .await?;
    let anonymous_tls = no_client_tls(&harness.pki.server_ca.certificate_pem)?;
    let result = probe_rejected(
        proxy.local_addr(),
        anonymous_tls,
        true,
        None,
        Some(StatusCode::FORBIDDEN),
    )
    .await;
    let proxy_cleanup = proxy.shutdown().await;
    let relay_cleanup = shutdown_relay(relay, "CloudFront anonymous viewer relay shutdown").await;
    combine_results(result, proxy_cleanup, relay_cleanup)?;

    // An edge can also present a certificate issued by a different viewer
    // CA.  The fixture peer CA is accepted by this edge but is deliberately
    // not a viewer trust root on the relay (it is used only for the separate
    // origin mTLS leg).  The forwarded identity must therefore receive the
    // same static viewer-admission response.
    let relay = start_relay(harness, origin.server, origin.pin).await?;
    let proxy = start_proxy_with_viewer_ca(
        harness,
        relay.device_addr,
        origin.client_chain,
        origin.client_key,
        HeaderMode::Valid,
        harness.pki.peer_ca.certificate_pem.as_bytes(),
        ViewerCertificateFormat::CloudFront,
    )
    .await?;
    let untrusted_tls = tunnel_transport::load_client_config_from_pem_with_alpn(
        origin.client_chain.as_bytes(),
        origin.client_key.as_bytes(),
        harness.pki.server_ca.certificate_pem.as_bytes(),
        &[b"http/1.1"],
    )
    .map_err(|error| HarnessError::Pki(format!("CloudFront untrusted viewer TLS: {error}")))?;
    let result = probe_rejected(
        proxy.local_addr(),
        untrusted_tls,
        true,
        None,
        Some(StatusCode::FORBIDDEN),
    )
    .await;
    let proxy_cleanup = proxy.shutdown().await;
    let relay_cleanup = shutdown_relay(relay, "CloudFront untrusted viewer relay shutdown").await;
    combine_results(result, proxy_cleanup, relay_cleanup)
}

async fn run_wrong_pin(
    harness: &crate::RunningHarness,
    origin: TestOrigin<'_>,
    viewer_der: &[u8],
) -> Result<()> {
    let relay = start_relay(harness, origin.server, origin.pin).await?;
    let proxy = start_proxy(
        harness,
        relay.device_addr,
        origin.client_chain,
        origin.client_key,
        HeaderMode::Valid,
    )
    .await?;
    let tls = tunnel_transport::load_client_config_from_pem_with_alpn(
        harness.topology.devices_a[0]
            .certificate
            .certificate_pem
            .as_bytes(),
        harness.topology.devices_a[0]
            .certificate
            .private_key_pem
            .as_bytes(),
        harness.pki.server_ca.certificate_pem.as_bytes(),
        &[b"http/1.1"],
    )
    .map_err(|error| HarnessError::Pki(format!("CloudFront pin probe TLS: {error}")))?;
    let spoofed = rfc9440_field(viewer_der);
    let result = probe_rejected(
        proxy.local_addr(),
        tls,
        true,
        Some(spoofed.as_bytes()),
        None,
    )
    .await;
    let proxy_cleanup = proxy.shutdown().await;
    let relay_cleanup = shutdown_relay(relay, "CloudFront pin relay shutdown").await;
    match (result, proxy_cleanup, relay_cleanup) {
        (Ok(()), Ok(()), Ok(())) => Ok(()),
        (Err(error), Ok(()), Ok(())) => Err(HarnessError::Process(format!(
            "wrong origin pin probe failed with an unexpected error: {error}"
        ))),
        (Ok(()), Err(error), _) | (Ok(()), _, Err(error)) => Err(error),
        (Err(error), Err(proxy), _) | (Err(error), _, Err(proxy)) => Err(HarnessError::Process(
            format!("wrong origin pin probe: {error}; cleanup: {proxy}"),
        )),
    }
}

async fn verify_direct_origin_rejected(
    origin: TestOrigin<'_>,
    harness: &crate::RunningHarness,
) -> Result<()> {
    let relay = start_relay(harness, origin.server, origin.pin).await?;
    // This peer has the pinned origin identity but sends no viewer chain.
    // Origin TLS alone can never identify an enrolled device.
    let tls = tunnel_transport::load_client_config_from_pem_with_alpn(
        origin.client_chain.as_bytes(),
        origin.client_key.as_bytes(),
        harness.pki.server_ca.certificate_pem.as_bytes(),
        &[b"http/1.1"],
    )
    .map_err(|error| HarnessError::Pki(format!("direct origin TLS: {error}")))?;
    let result = probe_rejected(
        relay.device_addr,
        tls,
        false,
        None,
        Some(StatusCode::FORBIDDEN),
    )
    .await;
    let cleanup = shutdown_relay(relay, "direct origin relay shutdown").await;
    match (result, cleanup) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(error), Ok(())) => Err(HarnessError::Process(format!(
            "direct origin traffic was unexpectedly accepted: {error}"
        ))),
        (Ok(()), Err(error)) | (Err(_), Err(error)) => Err(error),
    }
}

async fn start_relay(
    harness: &crate::RunningHarness,
    origin_server: &crate::CertificateMaterial,
    origin_pin: SpkiSha256,
) -> Result<RunningRelay> {
    start_relay_with_http_forward(harness, origin_server, origin_pin, None, Default::default())
        .await
}

async fn start_relay_with_http_forward(
    harness: &crate::RunningHarness,
    origin_server: &crate::CertificateMaterial,
    origin_pin: SpkiSha256,
    http_forward: Option<tunnel_relay::HttpForwardExports>,
    limits: tunnel_relay::RelayLimits,
) -> Result<RunningRelay> {
    let consumer_listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .map_err(HarnessError::Io)?;
    let device_listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .map_err(HarnessError::Io)?;
    let chain = chain(
        &origin_server.certificate_pem,
        &harness.pki.server_ca.certificate_pem,
    );
    let consumer_tls = tunnel_transport::load_server_config_from_pem(
        chain.as_bytes(),
        origin_server.private_key_pem.as_bytes(),
        None,
    )
    .map_err(|error| HarnessError::Pki(format!("CloudFront consumer TLS: {error}")))?;
    let device_tls = tunnel_transport::load_server_config_from_pem_with_alpn(
        chain.as_bytes(),
        origin_server.private_key_pem.as_bytes(),
        Some(harness.pki.peer_ca.certificate_pem.as_bytes()),
        &[b"http/1.1"],
    )
    .map_err(|error| HarnessError::Pki(format!("CloudFront origin TLS: {error}")))?;
    let cloudfront = CloudFrontOptions::new(
        harness.pki.device_ca.certificate_pem.as_bytes(),
        vec![origin_pin],
    )
    .map_err(|error| HarnessError::InvalidInput(format!("CloudFront options: {error}")))?;
    let catalog = harness.production_catalog()?;
    let catalog: SharedCatalog = Arc::new(catalog);
    let mut options = RelayOptions::new(harness.production_oidc_verifier()?);
    options.rotation = harness.rotation_config();
    options.limits = limits;
    let relay = Relay::start_with_listener_options(
        options,
        catalog,
        consumer_listener,
        device_listener,
        consumer_tls,
        device_tls,
        ListenerSocketOptions {
            cloudfront: Some(cloudfront),
            http_forward,
            ..ListenerSocketOptions::default()
        },
    )
    .await
    .map_err(|error| HarnessError::Process(format!("starting CloudFront relay: {error}")))?;
    crate::c11_capture::record_sentinel(
        "private_endpoint",
        relay.device_addr.to_string().as_bytes(),
    )?;
    crate::c11_capture::record_sentinel(
        "private_endpoint",
        relay.consumer_addr.to_string().as_bytes(),
    )?;
    Ok(relay)
}

pub(crate) async fn shutdown_relay(relay: RunningRelay, context: &str) -> Result<()> {
    let endpoints = [relay.device_addr, relay.consumer_addr];
    let result = relay
        .shutdown()
        .await
        .map_err(|error| HarnessError::Process(format!("{context}: {error}")));
    for endpoint in endpoints {
        let _ = crate::c11_capture::retire_sentinel(
            "private_endpoint",
            endpoint.to_string().as_bytes(),
        );
    }
    result
}

/// One clean control/data pair followed by fresh data credentials. Only
/// counts survive a handshake. An old value cannot authorize a later socket.
#[derive(Default)]
pub(crate) struct SyntheticBroker {
    issued: AtomicUsize,
    consumed: AtomicUsize,
}

impl GatewayCredentialProvider for SyntheticBroker {
    fn issue(&self, request: GatewayHandshakeRequest) -> GatewayCredentialFuture<'_> {
        let role = match request.role() {
            GatewaySocketRole::Control => "control",
            GatewaySocketRole::Data => "data",
        };
        let serial = self.issued.fetch_add(1, Ordering::AcqRel);
        Box::pin(async move {
            GatewayCredential::new(
                format!("Bearer fixture-{role}-{serial}"),
                std::time::SystemTime::now() + Duration::from_secs(30),
            )
        })
    }
}

impl SyntheticBroker {
    fn consume(&self, request: &[u8], credential: Option<&[u8]>) -> Result<()> {
        let serial = self.consumed.load(Ordering::Acquire);
        let role = if serial == 0 { "control" } else { "data" };
        if !request.starts_with(format!("GET /v1/tunnel/{role} HTTP/1.1\r\n").as_bytes())
            || credential != Some(format!("Bearer fixture-{role}-{serial}").as_bytes())
            || self.issued.load(Ordering::Acquire) != serial + 1
            || self
                .consumed
                .compare_exchange(serial, serial + 1, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
        {
            return Err(HarnessError::Http(
                "edge refused the gateway credential".into(),
            ));
        }
        Ok(())
    }

    pub(crate) fn observed_rotation(&self) -> bool {
        let consumed = self.consumed.load(Ordering::Acquire);
        consumed >= 3 && consumed == self.issued.load(Ordering::Acquire)
    }
}

#[derive(Clone)]
pub(crate) enum HeaderMode {
    Valid,
    Brokered(Arc<SyntheticBroker>),
    Missing,
    Malformed,
    /// Substitute a specific leaf for a refusal test.
    Override(Arc<[u8]>),
}

struct CloudFrontProxy {
    address: SocketAddr,
    cancel: CancellationToken,
    task: Option<JoinHandle<()>>,
}

impl CloudFrontProxy {
    async fn shutdown(mut self) -> Result<()> {
        self.cancel.cancel();
        let Some(mut task) = self.task.take() else {
            return Ok(());
        };
        match timeout(CLEANUP_TIMEOUT, &mut task).await {
            Ok(_) => Ok(()),
            Err(_) => {
                task.abort();
                let _ = task.await;
                Err(HarnessError::Timeout(
                    "CloudFront edge task did not stop".to_owned(),
                ))
            }
        }
    }

    fn local_addr(&self) -> SocketAddr {
        self.address
    }
}

impl Drop for CloudFrontProxy {
    fn drop(&mut self) {
        let endpoint = self.address.to_string();
        let _ = crate::c11_capture::retire_sentinel("private_endpoint", endpoint.as_bytes());
        self.cancel.cancel();
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

fn optional_viewer_server_config(
    certificate_pem: &[u8],
    private_key_pem: &[u8],
    viewer_ca_pem: &[u8],
) -> Result<Arc<rustls::ServerConfig>> {
    let mut certificates = certificate_pem;
    let certificate_chain = tunnel_transport::pem::certs(&mut certificates)
        .collect::<std::io::Result<Vec<_>>>()
        .map_err(|error| HarnessError::Pki(format!("CloudFront viewer certificate: {error}")))?;
    if certificate_chain.is_empty() {
        return Err(HarnessError::Pki(
            "CloudFront viewer certificate chain was empty".to_owned(),
        ));
    }
    let mut key = private_key_pem;
    let private_key = tunnel_transport::pem::private_key(&mut key)
        .map_err(|error| HarnessError::Pki(format!("CloudFront viewer private key: {error}")))?
        .ok_or_else(|| HarnessError::Pki("CloudFront viewer private key was missing".to_owned()))?;
    let roots = tunnel_transport::require_root_certificates(viewer_ca_pem)
        .map_err(|error| HarnessError::Pki(format!("CloudFront viewer CA: {error}")))?;
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::new(provider),
    )
    .allow_unauthenticated()
    .build()
    .map_err(|error| HarnessError::Pki(format!("CloudFront viewer verifier: {error}")))?;
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .map_err(|error| HarnessError::Pki(format!("CloudFront viewer TLS versions: {error}")))?
    .with_client_cert_verifier(verifier)
    .with_single_cert(certificate_chain, private_key)
    .map_err(|error| HarnessError::Pki(format!("CloudFront viewer certificate: {error}")))?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

/// Small crate-internal edge handle for sibling acceptance gates that need to
/// drive a real HTTP client through the same synthetic CloudFront boundary.
/// It intentionally exposes only the loopback address and bounded shutdown.
pub(crate) struct SyntheticCloudFront {
    proxy: CloudFrontProxy,
}

impl SyntheticCloudFront {
    pub(crate) async fn open(
        harness: &crate::RunningHarness,
        origin_addr: SocketAddr,
        origin_client_chain: &str,
        origin_client_key: &str,
    ) -> Result<Self> {
        Self::open_with_format(
            harness,
            origin_addr,
            origin_client_chain,
            origin_client_key,
            ViewerCertificateFormat::CloudFront,
        )
        .await
    }

    pub(crate) async fn open_with_format(
        harness: &crate::RunningHarness,
        origin_addr: SocketAddr,
        origin_client_chain: &str,
        origin_client_key: &str,
        format: ViewerCertificateFormat,
    ) -> Result<Self> {
        Self::open_with_mode(
            harness,
            origin_addr,
            origin_client_chain,
            origin_client_key,
            HeaderMode::Valid,
            format,
        )
        .await
    }

    pub(crate) async fn open_with_mode(
        harness: &crate::RunningHarness,
        origin_addr: SocketAddr,
        origin_client_chain: &str,
        origin_client_key: &str,
        mode: HeaderMode,
        format: ViewerCertificateFormat,
    ) -> Result<Self> {
        Ok(Self {
            proxy: start_proxy_with_viewer_ca(
                harness,
                origin_addr,
                origin_client_chain,
                origin_client_key,
                mode,
                harness.pki.device_ca.certificate_pem.as_bytes(),
                format,
            )
            .await?,
        })
    }

    pub(crate) fn local_addr(&self) -> SocketAddr {
        self.proxy.local_addr()
    }

    pub(crate) async fn shutdown(self) -> Result<()> {
        self.proxy.shutdown().await
    }
}

pub(crate) async fn start_synthetic_relay(
    harness: &crate::RunningHarness,
    origin_server: &crate::CertificateMaterial,
    origin_pin: SpkiSha256,
) -> Result<RunningRelay> {
    start_relay(harness, origin_server, origin_pin).await
}

/// Start the synthetic CloudFront origin relay with an explicit consumer
/// profile set. The ordinary CloudFront gate has no HTTP-forward route; the
/// HTTP proxy gate uses this helper to exercise the same pinned origin and
/// edge path while enabling only `http-proxy-v1` on the consumer listener.
pub(crate) async fn start_synthetic_relay_with_http_forward(
    harness: &crate::RunningHarness,
    origin_server: &crate::CertificateMaterial,
    origin_pin: SpkiSha256,
    http_forward: tunnel_relay::HttpForwardExports,
    limits: tunnel_relay::RelayLimits,
) -> Result<RunningRelay> {
    start_relay_with_http_forward(
        harness,
        origin_server,
        origin_pin,
        Some(http_forward),
        limits,
    )
    .await
}

async fn start_proxy(
    harness: &crate::RunningHarness,
    origin_addr: SocketAddr,
    origin_client_chain: &str,
    origin_client_key: &str,
    mode: HeaderMode,
) -> Result<CloudFrontProxy> {
    start_proxy_with_viewer_ca(
        harness,
        origin_addr,
        origin_client_chain,
        origin_client_key,
        mode,
        harness.pki.device_ca.certificate_pem.as_bytes(),
        ViewerCertificateFormat::CloudFront,
    )
    .await
}

async fn start_proxy_with_viewer_ca(
    harness: &crate::RunningHarness,
    origin_addr: SocketAddr,
    origin_client_chain: &str,
    origin_client_key: &str,
    mode: HeaderMode,
    viewer_ca_pem: &[u8],
    format: ViewerCertificateFormat,
) -> Result<CloudFrontProxy> {
    let viewer_server = harness.pki.issue_server("cloudfront-viewer-edge")?;
    let viewer_server_chain = chain(
        &viewer_server.certificate_pem,
        &harness.pki.server_ca.certificate_pem,
    );
    let viewer_tls = optional_viewer_server_config(
        viewer_server_chain.as_bytes(),
        viewer_server.private_key_pem.as_bytes(),
        viewer_ca_pem,
    )
    .map_err(|error| HarnessError::Pki(format!("CloudFront edge TLS: {error}")))?;
    let origin_tls = tunnel_transport::load_client_config_from_pem_with_alpn(
        origin_client_chain.as_bytes(),
        origin_client_key.as_bytes(),
        harness.pki.server_ca.certificate_pem.as_bytes(),
        &[b"http/1.1"],
    )
    .map_err(|error| HarnessError::Pki(format!("CloudFront origin client TLS: {error}")))?;
    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .map_err(HarnessError::Io)?;
    let address = listener.local_addr().map_err(HarnessError::Io)?;
    crate::c11_capture::record_sentinel("private_endpoint", address.to_string().as_bytes())?;
    let cancel = CancellationToken::new();
    let task = tokio::spawn(serve_proxy(
        listener,
        TlsAcceptor::from(viewer_tls),
        TlsConnector::from(origin_tls),
        origin_addr,
        cancel.clone(),
        mode,
        format,
    ));
    Ok(CloudFrontProxy {
        address,
        cancel,
        task: Some(task),
    })
}

async fn serve_proxy(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    connector: TlsConnector,
    origin_addr: SocketAddr,
    cancel: CancellationToken,
    mode: HeaderMode,
    format: ViewerCertificateFormat,
) {
    let mut connections = JoinSet::new();
    let permits = Arc::new(tokio::sync::Semaphore::new(MAX_PROXY_CONNECTIONS));
    loop {
        tokio::select! {
            () = cancel.cancelled() => break,
            accepted = listener.accept() => {
                let Ok((stream, _)) = accepted else { break };
                let permit = match Arc::clone(&permits).try_acquire_owned() {
                    Ok(permit) => permit,
                    Err(_) => {
                        drop(stream);
                        continue;
                    }
                };
                let acceptor = acceptor.clone();
                let connector = connector.clone();
                let cancel = cancel.clone();
                let mode = mode.clone();
                connections.spawn(async move {
                    let _permit = permit;
                    proxy_connection(
                        stream,
                        acceptor,
                        connector,
                        origin_addr,
                        cancel,
                        mode,
                        format,
                    )
                    .await;
                });
            }
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
        }
    }
    cancel.cancel();
    while connections.join_next().await.is_some() {}
}

async fn proxy_connection(
    stream: TcpStream,
    acceptor: TlsAcceptor,
    connector: TlsConnector,
    origin_addr: SocketAddr,
    cancel: CancellationToken,
    mode: HeaderMode,
    format: ViewerCertificateFormat,
) {
    // Match both tunnel endpoints. An 8 KiB flow-control window needs
    // hundreds of short credit updates for a single large response.
    // Holding them for TCP acknowledgements can exhaust the HTTP deadline.
    if stream.set_nodelay(true).is_err() {
        return;
    }
    let mut viewer = match timeout(IO_TIMEOUT, acceptor.accept(stream)).await {
        Ok(Ok(stream)) => stream,
        _ => return,
    };
    let viewer_der = viewer
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|certificates| certificates.first())
        .map(|certificate| certificate.as_ref().to_vec());
    let request = match timeout(IO_TIMEOUT, read_request_head(&mut viewer)).await {
        Ok(Ok(request)) => request,
        _ => return,
    };
    let request = match rewrite_request(&request, mode, viewer_der.as_deref(), format) {
        Ok(request) => request,
        Err(_) => return,
    };
    let upstream = match timeout(IO_TIMEOUT, TcpStream::connect(origin_addr)).await {
        Ok(Ok(stream)) => stream,
        _ => return,
    };
    if upstream.set_nodelay(true).is_err() {
        return;
    }
    let name = match rustls::pki_types::ServerName::try_from("localhost".to_owned()) {
        Ok(name) => name,
        Err(_) => return,
    };
    let mut origin = match timeout(IO_TIMEOUT, connector.connect(name, upstream)).await {
        Ok(Ok(stream)) => stream,
        _ => return,
    };
    if !matches!(
        timeout(IO_TIMEOUT, origin.write_all(&request)).await,
        Ok(Ok(()))
    ) {
        return;
    }
    if !matches!(timeout(IO_TIMEOUT, origin.flush()).await, Ok(Ok(()))) {
        return;
    }
    tokio::select! {
        () = cancel.cancelled() => {}
        _ = tokio::io::copy_bidirectional(&mut viewer, &mut origin) => {}
    }
}

async fn read_request_head<S>(stream: &mut S) -> Result<Vec<u8>>
where
    S: tokio::io::AsyncRead + Unpin,
{
    let mut head = Vec::with_capacity(4096);
    loop {
        let mut chunk = [0_u8; 4096];
        let count = stream.read(&mut chunk).await.map_err(HarnessError::Io)?;
        if count == 0 {
            return Err(HarnessError::Http(
                "CloudFront viewer closed before the HTTP request head".to_owned(),
            ));
        }
        head.extend_from_slice(&chunk[..count]);
        if let Some(end) = head.windows(4).position(|window| window == b"\r\n\r\n") {
            head.truncate(end + 4);
            return Ok(head);
        }
        if head.len() > MAX_REQUEST_HEAD_BYTES {
            return Err(HarnessError::Http(
                "CloudFront viewer request head exceeded its bound".to_owned(),
            ));
        }
    }
}

fn rewrite_request(
    request: &[u8],
    mode: HeaderMode,
    viewer_der: Option<&[u8]>,
    format: ViewerCertificateFormat,
) -> Result<Vec<u8>> {
    let end = request
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or_else(|| HarnessError::Http("CloudFront request head was incomplete".to_owned()))?;
    let mut rewritten = Vec::with_capacity(request.len() + 1024);
    let mut credential = None;
    for line in request[..end].split(|byte| *byte == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            continue;
        }
        if let Some(colon) = line.iter().position(|byte| *byte == b':') {
            let name = trim_ascii(&line[..colon]);
            if name.eq_ignore_ascii_case(b"client-cert")
                || name.eq_ignore_ascii_case(b"client-cert-chain")
            {
                continue;
            }
            if name.eq_ignore_ascii_case(tunnel_exit_node::GATEWAY_CREDENTIAL_HEADER.as_bytes()) {
                if !matches!(mode, HeaderMode::Brokered(_)) || credential.is_some() {
                    return Err(HarnessError::Http("unexpected gateway credential".into()));
                }
                credential = Some(trim_ascii(&line[colon + 1..]));
                continue;
            }
        }
        rewritten.extend_from_slice(line);
        rewritten.extend_from_slice(b"\r\n");
    }
    match mode {
        HeaderMode::Valid | HeaderMode::Brokered(_) => {
            let der = viewer_der.ok_or_else(|| {
                HarnessError::Http("CloudFront viewer certificate was absent".to_owned())
            })?;
            if let HeaderMode::Brokered(broker) = mode {
                broker.consume(request, credential)?;
            }
            append_viewer_header(&mut rewritten, der, format);
        }
        HeaderMode::Missing => {}
        HeaderMode::Malformed => {
            rewritten.extend_from_slice(b"client-cert: :not-a-certificate:\r\n")
        }
        HeaderMode::Override(der) => append_viewer_header(&mut rewritten, &der, format),
    }
    rewritten.extend_from_slice(b"\r\n");
    Ok(rewritten)
}

#[test]
fn brokered_edge_consumes_each_value_once_before_forwarding_viewer_evidence() {
    let broker = Arc::new(SyntheticBroker::default());
    let rewrite = |input: &str| {
        rewrite_request(
            input.as_bytes(),
            HeaderMode::Brokered(broker.clone()),
            Some(b"viewer"),
            ViewerCertificateFormat::Rfc9440,
        )
    };
    let control = "GET /v1/tunnel/control HTTP/1.1\r\n";
    let header = "X-Agent-Uplink-Gateway-Credential: Bearer fixture-control-0\r\n";
    let request = format!("{control}{header}Client-Cert: :spoofed:\r\n\r\n");
    assert!(rewrite(&request).is_err(), "an unissued value was accepted");
    broker.issued.store(1, Ordering::Release);
    assert!(rewrite(&format!("{control}\r\n")).is_err());
    assert!(rewrite(&format!("{control}{header}{header}\r\n")).is_err());
    assert!(rewrite(&request.replace("/control ", "/data ")).is_err());
    let forwarded = rewrite(&request).expect("one valid control credential");
    assert!(
        forwarded
            == format!("{control}client-cert: {}\r\n\r\n", rfc9440_field(b"viewer")).as_bytes()
    );
    assert!(rewrite(&request).is_err(), "credential replay was accepted");
    for serial in [1, 2] {
        broker.issued.store(serial + 1, Ordering::Release);
        let head = "GET /v1/tunnel/data HTTP/1.1\r\nAuthorization: Bearer attachment\r\n";
        let header = format!("x-agent-uplink-gateway-credential: Bearer fixture-data-{serial}\r\n");
        let request = format!("{head}{header}\r\n");
        let forwarded = rewrite(&request).expect("fresh data credential");
        assert!(
            forwarded
                == format!("{head}client-cert: {}\r\n\r\n", rfc9440_field(b"viewer")).as_bytes()
        );
        assert!(rewrite(&request).is_err());
    }
    assert!(broker.observed_rotation());
}

fn append_viewer_header(request: &mut Vec<u8>, der: &[u8], format: ViewerCertificateFormat) {
    request.extend_from_slice(b"client-cert: :");
    let encoded = base64_standard(der);
    match format {
        ViewerCertificateFormat::Rfc9440 => request.extend_from_slice(encoded.as_bytes()),
        ViewerCertificateFormat::CloudFront => {
            // The live passthrough edge percent-escapes only the base64 data.
            for byte in encoded.bytes() {
                match byte {
                    b'+' => request.extend_from_slice(b"%2B"),
                    b'/' => request.extend_from_slice(b"%2F"),
                    b'=' => request.extend_from_slice(b"%3D"),
                    _ => request.push(byte),
                }
            }
        }
    }
    request.extend_from_slice(b":\r\n");
}

fn trim_ascii(value: &[u8]) -> &[u8] {
    let start = value
        .iter()
        .position(|byte| !byte.is_ascii_whitespace())
        .unwrap_or(value.len());
    let end = value
        .iter()
        .rposition(|byte| !byte.is_ascii_whitespace())
        .map_or(start, |index| index + 1);
    &value[start..end]
}

fn chain(leaf: &str, ca: &str) -> String {
    format!("{leaf}{ca}")
}

pub(crate) fn rfc9440_field(der: &[u8]) -> String {
    format!(":{}:", base64_standard(der))
}

fn base64_standard(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut output = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let first = chunk[0];
        let second = chunk.get(1).copied().unwrap_or(0);
        let third = chunk.get(2).copied().unwrap_or(0);
        output.push(TABLE[(first >> 2) as usize] as char);
        output.push(TABLE[(((first & 0x03) << 4) | (second >> 4)) as usize] as char);
        output.push(if chunk.len() > 1 {
            TABLE[(((second & 0x0f) << 2) | (third >> 6)) as usize] as char
        } else {
            '='
        });
        output.push(if chunk.len() > 2 {
            TABLE[(third & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    output
}

pub(crate) fn no_client_tls(server_ca_pem: &str) -> Result<Arc<ClientConfig>> {
    tunnel_transport::load_server_auth_client_config_from_pem_with_alpn(
        server_ca_pem.as_bytes(),
        &[b"http/1.1"],
    )
    .map_err(|error| HarnessError::Pki(format!("CloudFront no-client TLS: {error}")))
}

pub(crate) async fn probe_rejected(
    address: SocketAddr,
    tls: Arc<ClientConfig>,
    direct: bool,
    spoofed_header: Option<&[u8]>,
    expected_status: Option<StatusCode>,
) -> Result<()> {
    let url = format!("wss://localhost:{}/v1/tunnel/control", address.port());
    let mut request = url
        .into_client_request()
        .map_err(|error| HarnessError::Http(format!("CloudFront probe request: {error}")))?;
    request.headers_mut().insert(
        "sec-websocket-protocol",
        HeaderValue::from_static("agent-tunnel.control.v1"),
    );
    if let Some(value) = spoofed_header {
        let value = HeaderValue::from_bytes(value)
            .map_err(|error| HarnessError::Http(format!("CloudFront spoofed header: {error}")))?;
        request.headers_mut().insert("client-cert", value);
    }
    let result = timeout(
        IO_TIMEOUT,
        connect_async_tls_with_config(request, None, true, Some(Connector::Rustls(tls))),
    )
    .await;
    match result {
        Err(_) => Err(HarnessError::Timeout(
            "CloudFront negative probe timed out".to_owned(),
        )),
        Ok(Ok((mut socket, _))) => {
            let _ = socket.close(None).await;
            Err(HarnessError::Http(format!(
                "CloudFront {} probe unexpectedly upgraded",
                if direct { "direct" } else { "edge" }
            )))
        }
        Ok(Err(tokio_tungstenite::tungstenite::Error::Http(response))) => {
            let status = response.status();
            if let Some(expected) = expected_status {
                if status != expected {
                    return Err(HarnessError::Http(format!(
                        "CloudFront {} probe returned HTTP {}, expected {}",
                        if direct { "direct" } else { "edge" },
                        status.as_u16(),
                        expected.as_u16(),
                    )));
                }
            } else if !status.is_client_error() && !status.is_server_error() {
                return Err(HarnessError::Http(format!(
                    "CloudFront {} probe returned unexpected HTTP {}",
                    if direct { "direct" } else { "edge" },
                    status.as_u16(),
                )));
            }
            Ok(())
        }
        Ok(Err(_)) if expected_status.is_some() => Err(HarnessError::Http(format!(
            "CloudFront {} probe failed before expected HTTP {}",
            if direct { "direct" } else { "edge" },
            expected_status.expect("checked above").as_u16(),
        ))),
        Ok(Err(_)) => Ok(()),
    }
}

pub(crate) struct ClientProfile {
    pub(crate) config: tunnel_exit_node::ConnectConfig,
    _directory: TempDir,
}

pub(crate) fn write_client_profile(
    harness: &crate::RunningHarness,
    device_id: Uuid,
    service_id: Uuid,
    canary: &str,
    proxy_addr: SocketAddr,
    rotation: RotationConfig,
) -> Result<ClientProfile> {
    let device = harness
        .topology
        .devices_a
        .iter()
        .find(|device| device.id == device_id)
        .ok_or_else(|| HarnessError::InvalidInput("CloudFront device disappeared".to_owned()))?;
    write_client_profile_with_certificate(
        harness,
        device_id,
        service_id,
        canary,
        proxy_addr,
        rotation,
        &device.certificate,
    )
}

pub(crate) fn write_client_profile_with_certificate(
    harness: &crate::RunningHarness,
    device_id: Uuid,
    service_id: Uuid,
    canary: &str,
    proxy_addr: SocketAddr,
    rotation: RotationConfig,
    certificate: &crate::CertificateMaterial,
) -> Result<ClientProfile> {
    let directory = tempfile::tempdir().map_err(HarnessError::Io)?;
    let root = directory.path();
    let certificate_path = root.join("device-cert.pem");
    let key_path = root.join("device-key.pem");
    let server_ca_path = root.join("server-ca.pem");
    let config_path = root.join("client.toml");
    fs::write(&certificate_path, &certificate.certificate_pem).map_err(HarnessError::Io)?;
    fs::write(&key_path, &certificate.private_key_pem).map_err(HarnessError::Io)?;
    fs::write(&server_ca_path, &harness.pki.server_ca.certificate_pem).map_err(HarnessError::Io)?;
    for path in [&certificate_path, &key_path, &server_ca_path, &config_path] {
        crate::c11_capture::record_sentinel("filesystem_path", path.to_string_lossy().as_bytes())?;
    }
    let mut exports = BTreeMap::new();
    exports.insert(
        service_id.to_string(),
        LocalExport {
            kind: LocalExportKind::Echo,
            device_canary: Some(canary.to_owned()),
            mcp: None,
            acp: None,
            cua: None,
            fs: None,
            proxy: None,
        },
    );
    let config = tunnel_exit_node::ConnectConfig {
        device_id: device_id.to_string(),
        relay_url: format!("wss://localhost:{}/v1/tunnel/control", proxy_addr.port()),
        gateway_credential_file: None,
        viewer_mtls: None,
        credentials: tunnel_exit_node::CredentialConfig {
            client_certificate: certificate_path.clone(),
            client_key: key_path.clone(),
            server_ca: server_ca_path.clone(),
            key_policy: Default::default(),
            pinned: None,
        },
        exports,
        limits: tunnel_exit_node::LimitsConfig::default(),
        rotation,
        reconnect: Default::default(),
        supervisor: Default::default(),
        connection: Default::default(),
    };
    config.validate().map_err(|error| {
        HarnessError::InvalidInput(format!("CloudFront client profile invalid: {error}"))
    })?;
    fs::write(
        &config_path,
        format!(
            "device_id = {:?}\nrelay_url = {:?}\n\n[credentials]\nclient_certificate = {:?}\nclient_key = {:?}\nserver_ca = {:?}\n",
            config.device_id,
            config.relay_url,
            certificate_path.to_string_lossy(),
            key_path.to_string_lossy(),
            server_ca_path.to_string_lossy(),
        ),
    )
    .map_err(HarnessError::Io)?;
    Ok(ClientProfile {
        config,
        _directory: directory,
    })
}

pub(crate) struct ConsumerStream {
    socket: ConsumerSocket,
    closed: bool,
}

impl ConsumerStream {
    pub(crate) async fn round_trip(&mut self, payload: &[u8], canary: &[u8]) -> Result<()> {
        if payload.len() > MAX_RECORD_BYTES {
            return Err(HarnessError::InvalidInput(
                "CloudFront echo payload exceeds the 64 KiB bound".to_owned(),
            ));
        }
        crate::c11_capture::record_payload_sentinel(payload)?;
        let mut frame = Vec::with_capacity(4 + payload.len());
        frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        frame.extend_from_slice(payload);
        self.socket
            .send(Message::Binary(frame.into()))
            .await
            .map_err(|error| HarnessError::Http(format!("CloudFront echo send: {error}")))?;
        let response = timeout(IO_TIMEOUT, async {
            loop {
                match self.socket.next().await {
                    Some(Ok(Message::Binary(bytes))) => break Ok(bytes.to_vec()),
                    Some(Ok(Message::Ping(bytes))) => {
                        self.socket
                            .send(Message::Pong(bytes))
                            .await
                            .map_err(|error| {
                                HarnessError::Http(format!("CloudFront echo ping: {error}"))
                            })?;
                    }
                    Some(Ok(Message::Close(_))) | None => {
                        break Err(HarnessError::Http(
                            "CloudFront echo stream closed".to_owned(),
                        ));
                    }
                    Some(Ok(Message::Text(_))) => {
                        break Err(HarnessError::Http(
                            "CloudFront echo returned text".to_owned(),
                        ));
                    }
                    Some(Ok(Message::Pong(_))) | Some(Ok(Message::Frame(_))) => {}
                    Some(Err(error)) => {
                        break Err(HarnessError::Http(format!(
                            "CloudFront echo receive: {error}"
                        )));
                    }
                }
            }
        })
        .await
        .map_err(|_| HarnessError::Timeout("CloudFront echo receive timed out".to_owned()))??;
        if response.len() < 4 {
            return Err(HarnessError::Http(
                "CloudFront echo response was truncated".to_owned(),
            ));
        }
        let declared = u32::from_be_bytes(response[..4].try_into().unwrap()) as usize;
        if declared != response.len() - 4 || declared < canary.len() {
            return Err(HarnessError::Http(
                "CloudFront echo length was invalid".to_owned(),
            ));
        }
        if response[4..4 + canary.len()] != *canary || response[4 + canary.len()..] != *payload {
            return Err(HarnessError::Http(
                "CloudFront echo bytes did not match".to_owned(),
            ));
        }
        Ok(())
    }

    pub(crate) async fn close(&mut self) -> Result<()> {
        if self.closed {
            return Ok(());
        }
        self.closed = true;
        let _ = timeout(
            Duration::from_secs(5),
            self.socket.send(Message::Close(None)),
        )
        .await;
        Ok(())
    }
}

pub(crate) async fn open_consumer_stream(
    consumer_addr: SocketAddr,
    server_ca_der: &[u8],
    token: &str,
    device_id: Uuid,
    service_id: Uuid,
) -> Result<ConsumerStream> {
    let tls = consumer_tls(server_ca_der)?;
    let url = format!(
        "wss://localhost:{}/v1/devices/{device_id}/services/{service_id}/stream",
        consumer_addr.port()
    );
    let mut request = url
        .into_client_request()
        .map_err(|error| HarnessError::Http(format!("CloudFront consumer request: {error}")))?;
    request.headers_mut().insert(
        "authorization",
        HeaderValue::from_str(&format!("Bearer {token}"))
            .map_err(|error| HarnessError::Http(format!("CloudFront consumer token: {error}")))?,
    );
    request.headers_mut().insert(
        "sec-websocket-protocol",
        HeaderValue::from_static(ECHO_SUBPROTOCOL),
    );
    let (socket, response) = timeout(
        IO_TIMEOUT,
        connect_async_tls_with_config(request, None, true, Some(Connector::Rustls(tls))),
    )
    .await
    .map_err(|_| HarnessError::Timeout("CloudFront consumer handshake timed out".to_owned()))?
    .map_err(|error| HarnessError::Http(format!("CloudFront consumer handshake: {error}")))?;
    if response
        .headers()
        .get("sec-websocket-protocol")
        .and_then(|value| value.to_str().ok())
        != Some(ECHO_SUBPROTOCOL)
    {
        return Err(HarnessError::Http(
            "CloudFront consumer subprotocol was not selected".to_owned(),
        ));
    }
    Ok(ConsumerStream {
        socket,
        closed: false,
    })
}

fn consumer_tls(server_ca_der: &[u8]) -> Result<Arc<ClientConfig>> {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(server_ca_der.to_vec()))
        .map_err(|error| HarnessError::Pki(format!("CloudFront consumer CA: {error}")))?;
    let config =
        ClientConfig::builder_with_provider(rustls::crypto::aws_lc_rs::default_provider().into())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|error| HarnessError::Pki(format!("CloudFront consumer TLS: {error}")))?
            .with_root_certificates(roots)
            .with_no_client_auth();
    Ok(Arc::new(config))
}

fn combine_results<T>(
    result: Result<T>,
    first_cleanup: Result<()>,
    second_cleanup: Result<()>,
) -> Result<T> {
    match (result, first_cleanup, second_cleanup) {
        (Ok(value), Ok(()), Ok(())) => Ok(value),
        (Err(error), Ok(()), Ok(())) => Err(error),
        (Ok(_), Err(error), Ok(())) | (Ok(_), Ok(()), Err(error)) => Err(error),
        (Err(error), Err(first), Ok(())) | (Err(error), Ok(()), Err(first)) => {
            Err(HarnessError::Process(format!("{error}; cleanup: {first}")))
        }
        (Ok(_), Err(first), Err(second)) => {
            Err(HarnessError::Process(format!("cleanup: {first}; {second}")))
        }
        (Err(error), Err(first), Err(second)) => Err(HarnessError::Process(format!(
            "{error}; cleanup: {first}; {second}"
        ))),
    }
}
