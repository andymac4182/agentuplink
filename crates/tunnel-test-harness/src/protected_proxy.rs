//! Local two-hop protected viewer ingress acceptance coverage.
//!
//! A synthetic edge terminates viewer TLS and replaces certificate assertion
//! headers. It dials a separately authenticated gateway, which dials the
//! relay using a pinned final-hop client identity. The relay validates the
//! viewer chain per request before the ordinary control/data admission path.

use crate::{
    Harness, HarnessError, HarnessOptions, OidcTokenOptions, Result,
    cloudfront::{self, HeaderMode, SyntheticBroker, SyntheticCloudFront},
};
use chrono::Utc;
use rustls::{ClientConfig, pki_types::ServerName};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::{JoinHandle, JoinSet},
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_tungstenite::{
    Connector, connect_async_tls_with_config,
    tungstenite::{client::IntoClientRequest, http::HeaderValue},
};
use tokio_util::sync::CancellationToken;
use tunnel_catalog::{Catalog, SharedCatalog};
use tunnel_core::RotationConfig;
use tunnel_exit_node::{ConnectOptions, DeviceAuth};
use tunnel_relay::{
    ListenerSocketOptions, ProtectedProxyOptions, Relay, RelayOptions, RunningRelay,
    ViewerCertificateFormat,
};
use uuid::Uuid;

const STARTUP_TIMEOUT: Duration = Duration::from_secs(30);
const SCENARIO_TIMEOUT: Duration = Duration::from_secs(150);
const CLEANUP_TIMEOUT: Duration = Duration::from_secs(30);
const IO_TIMEOUT: Duration = Duration::from_secs(10);
const RECONNECT_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_REQUEST_HEAD_BYTES: usize = 64 * 1024;
const MAX_GATEWAY_CONNECTIONS: usize = 8;

/// Run the isolated two-hop protected-proxy acceptance gate.
pub async fn verify() -> Result<()> {
    let rotation = RotationConfig {
        interval_seconds: 3,
        handshake_timeout_seconds: 1,
        overlap_seconds: 2,
    };
    let options = HarnessOptions::from_env()?.rotation(rotation.clone());
    let harness = timeout(STARTUP_TIMEOUT, Harness::start(options))
        .await
        .map_err(|_| {
            HarnessError::Timeout("protected-proxy harness startup timed out".to_owned())
        })??;
    let result = timeout(SCENARIO_TIMEOUT, run_scenario(&harness, rotation)).await;
    let result = match result {
        Ok(result) => result,
        Err(_) => Err(HarnessError::Timeout(
            "protected-proxy acceptance exceeded its bounded scenario timeout".to_owned(),
        )),
    };
    let cleanup = timeout(CLEANUP_TIMEOUT, harness.shutdown()).await;
    let cleanup = match cleanup {
        Ok(result) => result,
        Err(_) => Err(HarnessError::Timeout(
            "protected-proxy harness cleanup exceeded its bounded timeout".to_owned(),
        )),
    };
    match (result, cleanup) {
        (Ok(()), Ok(())) => {
            println!(
                "protected-proxy acceptance passed: two_hop_tls=true real_exit_echo=true data_rotation=true reconnect=true cloudfront=true rfc9440=true matching_key_proof=true proof_mismatch_refused=true missing_viewer=true spoofed_header=true expired_viewer=true mismatched_credential=true revoked_credential=true untrusted_last_hop=true direct_origin_blocked=true brokered_dual_rotation=true"
            );
            Ok(())
        }
        (Err(error), Ok(())) => Err(error),
        (Ok(()), Err(error)) => Err(error),
        (Err(error), Err(cleanup)) => Err(HarnessError::Process(format!(
            "{error}; protected-proxy harness cleanup also failed: {cleanup}"
        ))),
    }
}

async fn run_scenario(harness: &crate::RunningHarness, rotation: RotationConfig) -> Result<()> {
    let device = harness.topology.devices_a.first().ok_or_else(|| {
        HarnessError::InvalidInput("protected-proxy fixture has no device".to_owned())
    })?;
    let service_id = *harness
        .topology
        .service_ids
        .get(&device.id)
        .ok_or_else(|| {
            HarnessError::InvalidInput("protected-proxy device has no echo service".to_owned())
        })?;
    let canary = format!("protected-proxy-echo:{}", device.id);
    let origin_server = harness.pki.issue_server("protected-proxy-origin")?;
    let edge_client = harness.pki.issue_peer("protected-proxy-edge")?;
    let gateway_client = harness.pki.issue_peer("protected-proxy-gateway")?;
    let other_gateway_client = harness.pki.issue_peer("protected-proxy-unpinned-gateway")?;
    let relay = start_protected_relay(
        harness,
        &origin_server,
        &gateway_client,
        ViewerCertificateFormat::CloudFront,
        false,
    )
    .await?;
    let gateway = ProtectedGateway::start(
        harness,
        &origin_server,
        relay.device_addr,
        &gateway_client,
        &harness.pki.peer_ca.certificate_pem,
    )
    .await?;
    let edge_chain = chain(
        &edge_client.certificate_pem,
        &harness.pki.peer_ca.certificate_pem,
    );
    let edge = SyntheticCloudFront::open_with_format(
        harness,
        gateway.local_addr(),
        &edge_chain,
        &edge_client.private_key_pem,
        ViewerCertificateFormat::CloudFront,
    )
    .await?;

    cloudfront::run_connected_flow(
        harness,
        &rotation,
        device.id,
        service_id,
        &canary,
        (edge.local_addr(), relay.consumer_addr),
        (DeviceAuth::Mtls, None),
    )
    .await?;
    run_reconnect_flow(
        harness,
        &rotation,
        device.id,
        service_id,
        &canary,
        (edge.local_addr(), relay.consumer_addr),
        &gateway,
    )
    .await?;

    // RFC 9440 is a separately selectable relay profile. The caller-supplied
    // certificate field is discarded by the edge and replaced from the
    // viewer's actual TLS peer certificate.
    let rfc_relay = start_protected_relay(
        harness,
        &origin_server,
        &gateway_client,
        ViewerCertificateFormat::Rfc9440,
        false,
    )
    .await?;
    let rfc_gateway = ProtectedGateway::start(
        harness,
        &origin_server,
        rfc_relay.device_addr,
        &gateway_client,
        &harness.pki.peer_ca.certificate_pem,
    )
    .await?;
    let rfc_edge = SyntheticCloudFront::open_with_format(
        harness,
        rfc_gateway.local_addr(),
        &edge_chain,
        &edge_client.private_key_pem,
        ViewerCertificateFormat::Rfc9440,
    )
    .await?;
    let viewer_tls = viewer_client_tls(harness, &device.certificate)?;
    probe_upgraded(
        rfc_edge.local_addr(),
        viewer_tls.clone(),
        Some(b":spoofed:"),
    )
    .await?;
    rfc_edge.shutdown().await?;
    rfc_gateway.shutdown().await?;
    cloudfront::shutdown_relay(rfc_relay, "protected-proxy RFC 9440 relay shutdown").await?;

    run_viewer_header_refusal(
        harness,
        gateway.local_addr(),
        &edge_chain,
        &edge_client,
        &viewer_tls,
        HeaderMode::Missing,
        "missing viewer certificate",
    )
    .await?;
    run_viewer_header_refusal(
        harness,
        gateway.local_addr(),
        &edge_chain,
        &edge_client,
        &viewer_tls,
        HeaderMode::Malformed,
        "malformed viewer certificate",
    )
    .await?;
    let expired = harness
        .pki
        .issue_expired_device(device.tenant_id, device.id)?;
    run_viewer_header_refusal(
        harness,
        gateway.local_addr(),
        &edge_chain,
        &edge_client,
        &viewer_tls,
        HeaderMode::Override(Arc::from(expired.certificate_der.as_slice())),
        "expired viewer certificate",
    )
    .await?;

    // This certificate has the correct device URI and a trusted, currently
    // valid chain, but its SPKI was never enrolled in Redis. It must not reach
    // a ready exit session after the WebSocket upgrade.
    let mismatched = harness.pki.issue_device(device.tenant_id, device.id)?;
    let mismatch_edge = SyntheticCloudFront::open_with_mode(
        harness,
        gateway.local_addr(),
        &edge_chain,
        &edge_client.private_key_pem,
        HeaderMode::Override(Arc::from(mismatched.certificate_der.as_slice())),
        ViewerCertificateFormat::CloudFront,
    )
    .await?;
    let unregistered = cloudfront::write_client_profile_with_certificate(
        harness,
        device.id,
        service_id,
        &canary,
        mismatch_edge.local_addr(),
        rotation.clone(),
        &mismatched,
    )?;
    expect_exit_refusal(
        unregistered,
        ExpectedRefusal::Identity,
        "unregistered matching-device certificate",
    )
    .await?;
    mismatch_edge.shutdown().await?;

    // The real viewer proves the enrolled credential. If a gateway supplies
    // a different valid leaf for that same device UUID, the relay must reject
    // the proof before accepting a control session or consuming any ticket.
    let dual = start_protected_relay(
        harness,
        &origin_server,
        &gateway_client,
        ViewerCertificateFormat::Rfc9440,
        true,
    )
    .await?;
    let dual_gateway = ProtectedGateway::start(
        harness,
        &origin_server,
        dual.device_addr,
        &gateway_client,
        &harness.pki.peer_ca.certificate_pem,
    )
    .await?;
    let dual_edge = SyntheticCloudFront::open_with_format(
        harness,
        dual_gateway.local_addr(),
        &edge_chain,
        &edge_client.private_key_pem,
        ViewerCertificateFormat::Rfc9440,
    )
    .await?;
    cloudfront::probe_rejected(
        dual_edge.local_addr(),
        viewer_tls.clone(),
        false,
        None,
        Some(http::StatusCode::UPGRADE_REQUIRED),
    )
    .await?;
    cloudfront::run_connected_flow(
        harness,
        &rotation,
        device.id,
        service_id,
        &canary,
        (dual_edge.local_addr(), dual.consumer_addr),
        (DeviceAuth::MtlsAndKeyProof, None),
    )
    .await?;
    dual_edge.shutdown().await?;
    // A gateway can require its own credential before forwarding the viewer
    // certificate. The device must still prove the matching key on every
    // socket, including the replacement serving the original echo stream.
    let broker = Arc::new(SyntheticBroker::default());
    let broker_edge = SyntheticCloudFront::open_with_mode(
        harness,
        dual_gateway.local_addr(),
        &edge_chain,
        &edge_client.private_key_pem,
        HeaderMode::Brokered(broker.clone()),
        ViewerCertificateFormat::Rfc9440,
    )
    .await?;
    let broker_result = cloudfront::run_connected_flow(
        harness,
        &rotation,
        device.id,
        service_id,
        &canary,
        (broker_edge.local_addr(), dual.consumer_addr),
        (DeviceAuth::MtlsAndKeyProof, Some(broker.clone())),
    )
    .await;
    broker_edge.shutdown().await?;
    broker_result?;
    if !broker.observed_rotation() {
        return Err(HarnessError::Process(
            "edge did not consume a fresh credential for each device socket".into(),
        ));
    }
    let changed_leaf = SyntheticCloudFront::open_with_mode(
        harness,
        dual_gateway.local_addr(),
        &edge_chain,
        &edge_client.private_key_pem,
        HeaderMode::Override(Arc::from(mismatched.certificate_der.as_slice())),
        ViewerCertificateFormat::Rfc9440,
    )
    .await?;
    let mut profile = cloudfront::write_client_profile(
        harness,
        device.id,
        service_id,
        &canary,
        changed_leaf.local_addr(),
        rotation.clone(),
    )?;
    profile.config.connection.device_auth = DeviceAuth::MtlsAndKeyProof;
    let refusal = expect_exit_refusal(
        profile,
        ExpectedRefusal::KeyProof,
        "mismatched viewer and signing key",
    )
    .await;
    changed_leaf.shutdown().await?;
    dual_gateway.shutdown().await?;
    cloudfront::shutdown_relay(dual, "protected proxy dual proof shutdown").await?;
    refusal?;

    // Revocation is read from the authoritative Redis catalog, after a
    // previously valid viewer assertion and WebSocket upgrade.
    revoke_device_credential(harness, device.id, &device.certificate).await?;
    let revoked = cloudfront::write_client_profile(
        harness,
        device.id,
        service_id,
        &canary,
        edge.local_addr(),
        rotation,
    )?;
    expect_exit_refusal(
        revoked,
        ExpectedRefusal::Identity,
        "revoked viewer credential",
    )
    .await?;

    // A valid peer-CA client with a different SPKI cannot use the relay as an
    // origin. The failure happens before the relay receives HTTP headers.
    let unpinned_gateway = ProtectedGateway::start(
        harness,
        &origin_server,
        relay.device_addr,
        &other_gateway_client,
        &harness.pki.peer_ca.certificate_pem,
    )
    .await?;
    let untrusted_edge = SyntheticCloudFront::open_with_format(
        harness,
        unpinned_gateway.local_addr(),
        &edge_chain,
        &edge_client.private_key_pem,
        ViewerCertificateFormat::CloudFront,
    )
    .await?;
    cloudfront::probe_rejected(
        untrusted_edge.local_addr(),
        viewer_tls.clone(),
        false,
        None,
        None,
    )
    .await?;
    untrusted_edge.shutdown().await?;
    unpinned_gateway.shutdown().await?;

    let untrusted_pki = crate::FixturePki::new()?;
    let untrusted_hop = untrusted_pki.issue_peer("protected-proxy-untrusted-root")?;
    let untrusted_root_gateway = ProtectedGateway::start(
        harness,
        &origin_server,
        relay.device_addr,
        &untrusted_hop,
        &untrusted_pki.peer_ca.certificate_pem,
    )
    .await?;
    let untrusted_root_edge = SyntheticCloudFront::open_with_format(
        harness,
        untrusted_root_gateway.local_addr(),
        &edge_chain,
        &edge_client.private_key_pem,
        ViewerCertificateFormat::CloudFront,
    )
    .await?;
    cloudfront::probe_rejected(
        untrusted_root_edge.local_addr(),
        viewer_tls.clone(),
        false,
        None,
        None,
    )
    .await?;
    untrusted_root_edge.shutdown().await?;
    untrusted_root_gateway.shutdown().await?;

    // The final-hop certificate alone cannot impersonate a viewer, even when
    // someone connects directly to the relay's private origin address.
    let gateway_tls = tunnel_transport::load_client_config_from_pem_with_alpn(
        chain(
            &gateway_client.certificate_pem,
            &harness.pki.peer_ca.certificate_pem,
        )
        .as_bytes(),
        gateway_client.private_key_pem.as_bytes(),
        harness.pki.server_ca.certificate_pem.as_bytes(),
        &[b"http/1.1"],
    )
    .map_err(|error| HarnessError::Pki(format!("protected-proxy direct-origin TLS: {error}")))?;
    cloudfront::probe_rejected(
        relay.device_addr,
        gateway_tls,
        true,
        None,
        Some(http::StatusCode::FORBIDDEN),
    )
    .await?;
    let edge_tls = tunnel_transport::load_client_config_from_pem_with_alpn(
        edge_chain.as_bytes(),
        edge_client.private_key_pem.as_bytes(),
        harness.pki.server_ca.certificate_pem.as_bytes(),
        &[b"http/1.1"],
    )
    .map_err(|error| HarnessError::Pki(format!("protected-proxy direct edge TLS: {error}")))?;
    let direct_spoof = cloudfront::rfc9440_field(&device.certificate.certificate_der);
    cloudfront::probe_rejected(
        relay.device_addr,
        edge_tls,
        true,
        Some(direct_spoof.as_bytes()),
        None,
    )
    .await?;

    let gateway_cleanup = gateway.shutdown().await;
    let relay_cleanup = cloudfront::shutdown_relay(relay, "protected-proxy relay shutdown").await;
    match (gateway_cleanup, relay_cleanup) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(error), Ok(())) | (Ok(()), Err(error)) => Err(error),
        (Err(error), Err(cleanup)) => Err(HarnessError::Process(format!(
            "{error}; protected-proxy relay cleanup: {cleanup}"
        ))),
    }
}

async fn start_protected_relay(
    harness: &crate::RunningHarness,
    server: &crate::CertificateMaterial,
    final_hop: &crate::CertificateMaterial,
    certificate_format: ViewerCertificateFormat,
    require_proof: bool,
) -> Result<RunningRelay> {
    let consumer_listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .map_err(HarnessError::Io)?;
    let device_listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .map_err(HarnessError::Io)?;
    let server_chain = chain(
        &server.certificate_pem,
        &harness.pki.server_ca.certificate_pem,
    );
    let consumer_tls = tunnel_transport::load_server_config_from_pem(
        server_chain.as_bytes(),
        server.private_key_pem.as_bytes(),
        None,
    )
    .map_err(|error| HarnessError::Pki(format!("protected-proxy consumer TLS: {error}")))?;
    let device_tls = tunnel_transport::load_server_config_from_pem_with_alpn(
        server_chain.as_bytes(),
        server.private_key_pem.as_bytes(),
        Some(harness.pki.peer_ca.certificate_pem.as_bytes()),
        &[b"http/1.1"],
    )
    .map_err(|error| HarnessError::Pki(format!("protected-proxy final-hop TLS: {error}")))?;
    let pin = tunnel_transport::spki_sha256_from_der(&final_hop.certificate_der)
        .map_err(|error| HarnessError::Pki(format!("protected-proxy final-hop SPKI: {error}")))?;
    let viewer_ca = harness.pki.device_ca.certificate_pem.as_bytes();
    let peer_ca = harness.pki.peer_ca.certificate_pem.as_bytes();
    let protected_proxy = if require_proof {
        ProtectedProxyOptions::new_with_key_proof(
            viewer_ca,
            peer_ca,
            vec![pin],
            certificate_format,
            &["localhost".into()],
        )
    } else {
        ProtectedProxyOptions::new(viewer_ca, peer_ca, vec![pin], certificate_format)
    }
    .map_err(|error| HarnessError::InvalidInput(format!("protected-proxy options: {error}")))?;
    let catalog: SharedCatalog = Arc::new(harness.production_catalog()?);
    let mut options = RelayOptions::new(harness.production_oidc_verifier()?);
    options.rotation = harness.rotation_config();
    let relay = Relay::start_with_listener_options(
        options,
        catalog,
        consumer_listener,
        device_listener,
        consumer_tls,
        device_tls,
        ListenerSocketOptions {
            protected_proxy: Some(protected_proxy),
            ..ListenerSocketOptions::default()
        },
    )
    .await
    .map_err(|error| HarnessError::Process(format!("starting protected-proxy relay: {error}")))?;
    Ok(relay)
}

async fn run_viewer_header_refusal(
    harness: &crate::RunningHarness,
    gateway_addr: SocketAddr,
    edge_chain: &str,
    edge_client: &crate::CertificateMaterial,
    viewer_tls: &Arc<ClientConfig>,
    mode: HeaderMode,
    label: &str,
) -> Result<()> {
    let edge = SyntheticCloudFront::open_with_mode(
        harness,
        gateway_addr,
        edge_chain,
        &edge_client.private_key_pem,
        mode,
        ViewerCertificateFormat::CloudFront,
    )
    .await?;
    let result = cloudfront::probe_rejected(
        edge.local_addr(),
        viewer_tls.clone(),
        false,
        None,
        Some(http::StatusCode::FORBIDDEN),
    )
    .await;
    let cleanup = edge.shutdown().await;
    match (result, cleanup) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(error), Ok(())) => Err(HarnessError::Process(format!("{label}: {error}"))),
        (Ok(()), Err(error)) | (Err(_), Err(error)) => Err(error),
    }
}

async fn run_reconnect_flow(
    harness: &crate::RunningHarness,
    rotation: &RotationConfig,
    device_id: Uuid,
    service_id: Uuid,
    canary: &str,
    (edge_addr, consumer_addr): (SocketAddr, SocketAddr),
    gateway: &ProtectedGateway,
) -> Result<()> {
    use tunnel_exit_node::supervisor::{
        self, Event, Observer, OfflineStop, Resilience, SupervisorIpcMode, SupervisorOptions,
        TokenStop,
    };

    struct Sessions(tokio::sync::watch::Sender<Option<String>>);
    impl Observer for Sessions {
        fn event(&mut self, event: Event<'_>) {
            if let Event::Ready { session_id, .. } = event {
                self.0.send_replace(Some(session_id.to_owned()));
            }
        }
    }

    let profile = cloudfront::write_client_profile(
        harness,
        device_id,
        service_id,
        canary,
        edge_addr,
        rotation.clone(),
    )?;
    // A control loss ends the entire session. Run the same reconnect loop
    // as the stock CLI, and require fresh consumer traffic after a new HELLO.
    let options = SupervisorOptions {
        config: profile.config,
        reconnect: true,
        cua_opt_in: false,
        ipc: SupervisorIpcMode::Disabled,
        offline_stop: OfflineStop::Ordered,
        owner_busy_startup_grace: true,
        resilience: Resilience::Published,
        reconnect_now: Default::default(),
    };
    let cancel = CancellationToken::new();
    let mut stop = TokenStop::new(cancel.clone());
    let (events, mut ready) = tokio::sync::watch::channel(None);
    let mut sessions = Sessions(events);
    let supervisor = supervisor::run(options, &mut stop, &mut sessions);
    tokio::pin!(supervisor);
    let exercise = async {
        let mut previous = None;
        for (step, deadline) in [("before", STARTUP_TIMEOUT), ("after", RECONNECT_TIMEOUT)] {
            let current = timeout(
                deadline,
                ready.wait_for(|id| id.is_some() && *id != previous),
            )
            .await
            .map_err(|_| HarnessError::Timeout(format!("no new exit session {step} gateway cut")))?
            .map_err(|_| HarnessError::Process("exit supervisor ended before readiness".into()))?
            .clone();
            let token = harness.oidc.issue_with(
                &harness.topology.consumers_a[0].name,
                OidcTokenOptions {
                    expires_in: SCENARIO_TIMEOUT + Duration::from_secs(30),
                    ..OidcTokenOptions::default()
                },
            )?;
            let mut stream = cloudfront::open_consumer_stream(
                consumer_addr,
                &harness.pki.server_ca.certificate_der,
                &token,
                device_id,
                service_id,
            )
            .await?;
            stream
                .round_trip(
                    format!("protected-proxy-{step}-cut:{device_id}").as_bytes(),
                    canary.as_bytes(),
                )
                .await?;
            stream.close().await?;
            if previous.is_none() {
                previous = current;
                gateway.cut_active();
            }
        }
        Ok(())
    };
    let result = tokio::select! {
        result = exercise => result,
        ended = &mut supervisor => {
            let reason = ended.as_ref().err().map_or("early stop", |error| error.code());
            return Err(HarnessError::Process(format!("protected-proxy supervisor ended: {reason}")));
        }
    };
    cancel.cancel();
    let cleanup = timeout(CLEANUP_TIMEOUT, supervisor)
        .await
        .map_err(|_| HarnessError::Timeout("protected-proxy supervisor shutdown timed out".into()))?
        .map_err(|error| {
            HarnessError::Process(format!(
                "protected-proxy supervisor shutdown: {}",
                error.code()
            ))
        });
    match (result, cleanup) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(error), Ok(())) | (Ok(()), Err(error)) => Err(error),
        (Err(error), Err(cleanup)) => Err(HarnessError::Process(format!(
            "{error}; cleanup: {cleanup}"
        ))),
    }
}

enum ExpectedRefusal {
    Identity,
    KeyProof,
}

// connect returns a handle only after the control and data pair is ready.
// A timeout, local profile error or unrelated transport failure cannot prove
// that the relay checked the expected identity.
async fn expect_exit_refusal(
    profile: cloudfront::ClientProfile,
    expected: ExpectedRefusal,
    label: &str,
) -> Result<()> {
    use tunnel_exit_node::{ClientError, credentials::CredentialError};

    let result = timeout(
        STARTUP_TIMEOUT,
        tunnel_exit_node::connect(ConnectOptions::new(profile.config)),
    )
    .await
    .map_err(|_| HarnessError::Timeout(format!("{label} refusal timed out")))?;
    match (expected, result) {
        (
            ExpectedRefusal::Identity,
            Err(ClientError::Credential(CredentialError::RelayRefusedIdentity)),
        )
        | (
            ExpectedRefusal::KeyProof,
            Err(ClientError::Credential(CredentialError::RelayRefusedKeyProof)),
        ) => Ok(()),
        (_, Err(error)) => Err(HarnessError::Process(format!(
            "{label} unexpected failure: {error}"
        ))),
        (_, Ok(handle)) => {
            let _ = timeout(CLEANUP_TIMEOUT, handle.stop()).await;
            Err(HarnessError::Process(format!(
                "{label} unexpectedly reached a ready session"
            )))
        }
    }
}

async fn revoke_device_credential(
    harness: &crate::RunningHarness,
    device_id: Uuid,
    certificate: &crate::CertificateMaterial,
) -> Result<()> {
    let fingerprint = certificate.spki_fingerprint_sha256()?;
    let catalog = harness.production_catalog()?;
    let credential = catalog
        .resolve_credential(&fingerprint, Utc::now())
        .await
        .map_err(|error| {
            HarnessError::Redis(format!("resolving protected-proxy credential: {error}"))
        })?
        .ok_or_else(|| {
            HarnessError::Redis(
                "protected-proxy credential was not active before revocation".to_owned(),
            )
        })?;
    if credential.device_id != device_id {
        return Err(HarnessError::Redis(
            "protected-proxy fixture resolved a credential for another device".to_owned(),
        ));
    }
    catalog
        .revoke_credential(
            credential.tenant_id,
            credential.device_id,
            credential.credential_id,
            Utc::now(),
        )
        .await
        .map_err(|error| {
            HarnessError::Redis(format!("revoking protected-proxy credential: {error}"))
        })?;
    Ok(())
}

fn viewer_client_tls(
    harness: &crate::RunningHarness,
    viewer: &crate::CertificateMaterial,
) -> Result<Arc<ClientConfig>> {
    tunnel_transport::load_client_config_from_pem_with_alpn(
        viewer.certificate_pem.as_bytes(),
        viewer.private_key_pem.as_bytes(),
        harness.pki.server_ca.certificate_pem.as_bytes(),
        &[b"http/1.1"],
    )
    .map_err(|error| HarnessError::Pki(format!("protected-proxy viewer TLS: {error}")))
}

async fn probe_upgraded(
    address: SocketAddr,
    tls: Arc<ClientConfig>,
    spoofed_header: Option<&[u8]>,
) -> Result<()> {
    let url = format!("wss://localhost:{}/v1/tunnel/control", address.port());
    let mut request = url
        .into_client_request()
        .map_err(|error| HarnessError::Http(format!("protected-proxy probe request: {error}")))?;
    request.headers_mut().insert(
        "sec-websocket-protocol",
        HeaderValue::from_static("agent-tunnel.control.v1"),
    );
    if let Some(value) = spoofed_header {
        let value = HeaderValue::from_bytes(value).map_err(|error| {
            HarnessError::Http(format!("protected-proxy spoofed header: {error}"))
        })?;
        request.headers_mut().insert("client-cert", value);
    }
    match timeout(
        IO_TIMEOUT,
        connect_async_tls_with_config(request, None, true, Some(Connector::Rustls(tls))),
    )
    .await
    {
        Err(_) => Err(HarnessError::Timeout(
            "protected-proxy upgrade probe timed out".to_owned(),
        )),
        Ok(Ok((mut socket, _))) => {
            let _ = socket.close(None).await;
            Ok(())
        }
        Ok(Err(error)) => Err(HarnessError::Http(format!(
            "protected-proxy sanitized viewer assertion was not accepted: {error}"
        ))),
    }
}

struct ProtectedGateway {
    address: SocketAddr,
    cancel: CancellationToken,
    cuts: tokio::sync::watch::Sender<u64>,
    task: Option<JoinHandle<()>>,
}

impl ProtectedGateway {
    async fn start(
        harness: &crate::RunningHarness,
        server: &crate::CertificateMaterial,
        relay_addr: SocketAddr,
        final_hop: &crate::CertificateMaterial,
        final_hop_ca_pem: &str,
    ) -> Result<Self> {
        let server_chain = chain(
            &server.certificate_pem,
            &harness.pki.server_ca.certificate_pem,
        );
        let server_tls = tunnel_transport::load_server_config_from_pem_with_alpn(
            server_chain.as_bytes(),
            server.private_key_pem.as_bytes(),
            Some(harness.pki.peer_ca.certificate_pem.as_bytes()),
            &[b"http/1.1"],
        )
        .map_err(|error| {
            HarnessError::Pki(format!("protected-proxy gateway server TLS: {error}"))
        })?;
        let client_chain = chain(&final_hop.certificate_pem, final_hop_ca_pem);
        let client_tls = tunnel_transport::load_client_config_from_pem_with_alpn(
            client_chain.as_bytes(),
            final_hop.private_key_pem.as_bytes(),
            harness.pki.server_ca.certificate_pem.as_bytes(),
            &[b"http/1.1"],
        )
        .map_err(|error| {
            HarnessError::Pki(format!("protected-proxy gateway client TLS: {error}"))
        })?;
        Self::start_configs(
            relay_addr,
            TlsAcceptor::from(server_tls),
            TlsConnector::from(client_tls),
        )
        .await
    }

    async fn start_configs(
        relay_addr: SocketAddr,
        acceptor: TlsAcceptor,
        connector: TlsConnector,
    ) -> Result<Self> {
        let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .map_err(HarnessError::Io)?;
        let address = listener.local_addr().map_err(HarnessError::Io)?;
        let cancel = CancellationToken::new();
        let (cuts, receiver) = tokio::sync::watch::channel(0_u64);
        let task = tokio::spawn(serve_gateway(
            listener,
            acceptor,
            connector,
            relay_addr,
            cancel.clone(),
            receiver,
        ));
        Ok(Self {
            address,
            cancel,
            cuts,
            task: Some(task),
        })
    }

    fn local_addr(&self) -> SocketAddr {
        self.address
    }

    fn cut_active(&self) {
        self.cuts
            .send_modify(|generation| *generation = generation.wrapping_add(1));
    }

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
                    "protected-proxy gateway did not stop".to_owned(),
                ))
            }
        }
    }
}

impl Drop for ProtectedGateway {
    fn drop(&mut self) {
        self.cancel.cancel();
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

async fn serve_gateway(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    connector: TlsConnector,
    relay_addr: SocketAddr,
    cancel: CancellationToken,
    mut cuts: tokio::sync::watch::Receiver<u64>,
) {
    let permits = Arc::new(tokio::sync::Semaphore::new(MAX_GATEWAY_CONNECTIONS));
    let mut connections = JoinSet::new();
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
                // A later connection starts after any earlier cut. Mark that
                // generation as observed before cloning its receiver, so a
                // reconnect is not mistaken for a socket the cut should end.
                let _ = *cuts.borrow_and_update();
                let cuts = cuts.clone();
                connections.spawn(async move {
                    let _permit = permit;
                    gateway_connection(stream, acceptor, connector, relay_addr, cancel, cuts).await;
                });
            }
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
        }
    }
    cancel.cancel();
    while connections.join_next().await.is_some() {}
}

async fn gateway_connection(
    stream: TcpStream,
    acceptor: TlsAcceptor,
    connector: TlsConnector,
    relay_addr: SocketAddr,
    cancel: CancellationToken,
    mut cuts: tokio::sync::watch::Receiver<u64>,
) {
    if stream.set_nodelay(true).is_err() {
        return;
    }
    let mut downstream = match timeout(IO_TIMEOUT, acceptor.accept(stream)).await {
        Ok(Ok(stream)) => stream,
        _ => return,
    };
    let request = match timeout(IO_TIMEOUT, read_request_head(&mut downstream)).await {
        Ok(Ok(request)) => request,
        _ => return,
    };
    // A credential for the edge must never reach this second hop.
    if request.split(|byte| *byte == b'\n').any(|line| {
        line.split(|byte| *byte == b':').next().is_some_and(|name| {
            name.eq_ignore_ascii_case(tunnel_exit_node::GATEWAY_CREDENTIAL_HEADER.as_bytes())
        })
    }) {
        return;
    }
    let upstream = match timeout(IO_TIMEOUT, TcpStream::connect(relay_addr)).await {
        Ok(Ok(stream)) => stream,
        _ => return,
    };
    if upstream.set_nodelay(true).is_err() {
        return;
    }
    let name = match ServerName::try_from("localhost".to_owned()) {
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
    ) || !matches!(timeout(IO_TIMEOUT, origin.flush()).await, Ok(Ok(())))
    {
        return;
    }
    tokio::select! {
        () = cancel.cancelled() => {}
        _ = cuts.changed() => {}
        _ = tokio::io::copy_bidirectional(&mut downstream, &mut origin) => {}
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
                "protected-proxy edge closed before its request head".to_owned(),
            ));
        }
        head.extend_from_slice(&chunk[..count]);
        if let Some(end) = head.windows(4).position(|window| window == b"\r\n\r\n") {
            head.truncate(end + 4);
            return Ok(head);
        }
        if head.len() > MAX_REQUEST_HEAD_BYTES {
            return Err(HarnessError::Http(
                "protected-proxy request head exceeded its bound".to_owned(),
            ));
        }
    }
}

fn chain(leaf: &str, ca: &str) -> String {
    format!("{leaf}{ca}")
}
