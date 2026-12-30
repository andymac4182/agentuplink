//! Bounded real-socket coverage for the HTTP-only fixed-upstream proxy.
//!
//! The fixture deliberately keeps the authority in Redis and the upstream in
//! each device profile.  A consumer supplies only the enrolled device and
//! service UUIDs; the relay authorizes that pair and the device forwards to
//! its own configured loopback origin.

use std::{
    collections::{BTreeSet, HashSet},
    convert::Infallible,
    net::SocketAddr,
    sync::Arc,
    time::Duration,
};

use bytes::Bytes;
use chrono::Utc;
use http::{HeaderMap, Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    body::Incoming, client::conn::http1, server::conn::http1 as server_http1, service::service_fn,
};
use hyper_util::rt::TokioIo;
use rustls::{ClientConfig, RootCertStore, pki_types::CertificateDer};
use tempfile::TempDir;
use tokio::{
    net::{TcpListener, TcpStream},
    task::JoinHandle,
    time::timeout,
};
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;
use tunnel_catalog::{Catalog, GrantSpec, PermissionSet, ServiceSpec};
use tunnel_exit_node::{
    ConnectConfig, ConnectOptions, ConnectionHandle, CredentialConfig, HttpProxyConfig,
    LimitsConfig, LocalExport, LocalExportKind,
};
use tunnel_relay::{HttpForwardServeConfig, RunningRelay};
use uuid::Uuid;

use crate::{Harness, HarnessError, HarnessOptions, OidcTokenOptions, Result, RunningHarness};

pub(crate) mod connect;
pub(crate) mod settings;

const STARTUP_TIMEOUT: Duration = Duration::from_secs(30);
const SCENARIO_TIMEOUT: Duration = Duration::from_secs(120);
const CLEANUP_TIMEOUT: Duration = Duration::from_secs(30);
/// Longer than any offer lives at its owner.
const QUIET_EXIT: Duration = Duration::from_secs(3);
const IO_TIMEOUT: Duration = Duration::from_secs(10);
const BACKEND_BODY_LIMIT: usize = 2 * 1024 * 1024;
const RESPONSE_BODY_LIMIT: usize = 4 * 1024 * 1024;
const LARGE_TARGET: &str = "/large-round-trip";
const HELD_TARGET: &str = "/hold-owner-permit";
const PROXY_PROFILE: &str = "http-proxy-v1";
const REQUEST_TARGET: &str = "/status?foo=bar&repeat=one&repeat=two";
const REQUEST_BODY: &[u8] = b"http-proxy-request-body-8c3f2d91";
const RESPONSE_A: &[u8] = b"http-proxy-backend-a-response-1e5a7c20";
const RESPONSE_B: &[u8] = b"http-proxy-backend-b-response-4f8b2a76";
const REDIRECT_BODY: &[u8] = b"http-proxy-redirect-response-63de9b10";
const WORKLOAD_AUTHORIZATION_HEADER: &str = "x-authorization";
const WORKLOAD_AUTHORIZATION: &str = "Bearer synthetic-http-proxy-workload-token68";
const ENVOY_HOST: &str = "api.envoy.synthetic";

/// Run the HTTP-only proxy acceptance gate.
pub async fn verify() -> Result<()> {
    let options = HarnessOptions::from_env()?;
    let harness = timeout(STARTUP_TIMEOUT, Harness::start(options))
        .await
        .map_err(|_| HarnessError::Timeout("HTTP proxy harness startup timed out".to_owned()))??;

    let result = timeout(SCENARIO_TIMEOUT, run_scenario(&harness)).await;
    let result = match result {
        Ok(result) => result,
        Err(_) => Err(HarnessError::Timeout(
            "HTTP proxy acceptance exceeded its bounded scenario timeout".to_owned(),
        )),
    };
    let cleanup = timeout(CLEANUP_TIMEOUT, harness.shutdown()).await;
    let cleanup = match cleanup {
        Ok(result) => result,
        Err(_) => Err(HarnessError::Timeout(
            "HTTP proxy harness cleanup exceeded its bounded timeout".to_owned(),
        )),
    };
    match (result, cleanup) {
        (Ok(()), Ok(())) => {
            crate::production_cluster::verify_http_proxy_settings().await?;
            println!(
                "HTTP proxy acceptance passed: fixed_upstreams=true two_devices=true authorization=true identity_isolation=true request_shape=true header_stripping=true oversized_body_413=true no_redirects=true unavailable_upstream=true cloudfront_origin=true group_routing=true service_settings=true connect=true"
            );
            Ok(())
        }
        (Err(error), Ok(())) => Err(error),
        (Ok(()), Err(error)) => Err(error),
        (Err(error), Err(cleanup)) => Err(HarnessError::Process(format!(
            "{error}; HTTP proxy harness cleanup also failed: {cleanup}"
        ))),
    }
}

async fn run_scenario(harness: &RunningHarness) -> Result<()> {
    let mut resources = ProxyResources::default();
    let result = async {
        let backend_a = Backend::start("proxy-a", RESPONSE_A).await?;
        let backend_b = Backend::start("proxy-b", RESPONSE_B).await?;
        let upstream_a = backend_a.address();
        let upstream_b = backend_b.address();
        resources.backend_a = Some(backend_a);
        resources.backend_b = Some(backend_b);

        crate::c11_capture::record_payload_sentinel(REQUEST_BODY)?;
        crate::c11_capture::record_payload_sentinel(RESPONSE_A)?;
        crate::c11_capture::record_payload_sentinel(RESPONSE_B)?;
        crate::c11_capture::record_payload_sentinel(REDIRECT_BODY)?;

        let services = seed_proxy_services(harness).await?;
        let exports = HttpForwardServeConfig {
            profiles: vec![PROXY_PROFILE.to_owned()],
            request_body_bytes: None,
            response_body_bytes: None,
            deadline_seconds: Some(60),
            public_url: None,
            mounts: Vec::new(),
        }
        .exports()
        .map_err(|error| HarnessError::InvalidInput(format!("HTTP proxy exports: {error}")))?;

        let origin_server = harness.pki.issue_server("http-proxy-origin")?;
        let origin_client = harness.pki.issue_peer("http-proxy-origin-client")?;
        let origin_pin = tunnel_transport::spki_sha256_from_der(&origin_client.certificate_der)
            .map_err(|error| HarnessError::Pki(format!("HTTP proxy origin SPKI: {error}")))?;
        let origin_client_chain = format!(
            "{}{}",
            origin_client.certificate_pem, harness.pki.peer_ca.certificate_pem
        );
        let relay = crate::cloudfront::start_synthetic_relay_with_http_forward(
            harness,
            &origin_server,
            origin_pin,
            exports,
            // With the minimum session budget a 64 KiB payload and its
            // encoded copy exceed the data lane by one frame header.
            tunnel_relay::RelayLimits {
                max_queue_bytes: 256 * 1024,
                // Make the scoped limit observable with one held response.
                max_pending_operations_per_owner: 1,
                // Exercise the negotiated http-open-v1 profile against the
                // smallest legal relay queue.  This remains an opt-in gate;
                // all other HTTP proxy paths below must continue to work with
                // ordinary OPEN/challenge admission when no offer is ready.
                http_open_reservations: true,
                http_open_renew: true,
                ..Default::default()
            },
        )
        .await?;
        let consumer_addr = relay.consumer_addr;
        let relay_device_addr = relay.device_addr;
        resources.relay = Some(relay);
        let edge = crate::cloudfront::SyntheticCloudFront::open(
            harness,
            relay_device_addr,
            &origin_client_chain,
            &origin_client.private_key_pem,
        )
        .await?;
        resources.edge = Some(edge);
        let edge_addr = resources
            .edge
            .as_ref()
            .map(crate::cloudfront::SyntheticCloudFront::local_addr)
            .ok_or_else(|| HarnessError::Process("HTTP proxy edge disappeared".to_owned()))?;

        let client_a = connect_device(
            harness,
            &harness.topology.devices_a[0],
            &[
                // Service A has the device-side flag but not the catalog
                // capability, so it remains a plain service on the wire.
                (services.a, upstream_a, None, true),
                (services.b, upstream_b, None, false),
                (services.group_service_id, upstream_a, None, false),
                (
                    services.forward,
                    upstream_a,
                    Some(ENVOY_HOST.to_owned()),
                    true,
                ),
                (services.revocation, upstream_a, None, false),
                (services.fencing, upstream_a, None, false),
            ],
            edge_addr,
        )
        .await?;
        resources.devices.push(client_a);
        let client_b = connect_device(
            harness,
            &harness.topology.devices_a[1],
            &[
                (services.c, upstream_b, None, false),
                (services.group_service_id, upstream_b, None, false),
            ],
            edge_addr,
        )
        .await?;
        resources.devices.push(client_b);

        exercise_proxy(harness, &mut resources, services, consumer_addr).await?;
        exercise_late_offer(harness, &mut resources, services, consumer_addr).await?;
        let relay = resources
            .relay
            .as_ref()
            .ok_or_else(|| HarnessError::Process("HTTP proxy relay disappeared".to_owned()))?;
        let snapshot = relay
            .snapshot()
            .await
            .map_err(|error| HarnessError::Process(format!("HTTP proxy relay snapshot: {error}")))?;
        let snapshot = format!(
            "phase=http_proxy sessions={} application_dispatches={} consumer_chunk_reads={} stream_terminal_events={} http_writer_parks={} http_writer_reparks={} http_openings={:?}",
            snapshot.sessions.len(),
            snapshot.lifetime_application_dispatches,
            snapshot.lifetime_consumer_chunk_reads,
            snapshot.stream_terminal_events.len(),
            snapshot.http_writer_parks,
            snapshot.http_writer_reparks,
            snapshot.http_openings,
        );
        crate::c11_capture::record_snapshot("http-proxy-relay", snapshot.as_bytes())
    }
    .await;
    let cleanup = resources.shutdown().await;
    match (result, cleanup) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(error), Ok(())) => Err(error),
        (Ok(()), Err(error)) => Err(error),
        (Err(error), Err(cleanup)) => Err(HarnessError::Process(format!(
            "{error}; HTTP proxy resource cleanup: {cleanup}"
        ))),
    }
}

#[derive(Clone, Copy, Debug)]
struct ProxyServices {
    a: Uuid,
    b: Uuid,
    c: Uuid,
    forward: Uuid,
    revocation: Uuid,
    fencing: Uuid,
    group_id: Uuid,
    group_service_id: Uuid,
}

async fn seed_proxy_services(harness: &RunningHarness) -> Result<ProxyServices> {
    let principal = harness.topology.consumers_a.first().ok_or_else(|| {
        HarnessError::InvalidInput("HTTP proxy fixture has no consumer".to_owned())
    })?;
    let devices = harness.topology.devices_a.get(..2).ok_or_else(|| {
        HarnessError::InvalidInput("HTTP proxy fixture needs two tenant-A devices".to_owned())
    })?;
    let catalog = harness.production_catalog()?;
    let mut ids = [Uuid::nil(); 6];
    let service_devices = [
        &devices[0],
        &devices[0],
        &devices[1],
        &devices[0],
        &devices[0],
        &devices[0],
    ];
    for (index, device) in service_devices.iter().enumerate() {
        let service_id = Uuid::new_v4();
        let capabilities = if (2..=3).contains(&index) {
            serde_json::json!({
                "operations": ["http:invoke"],
                "http_forward_profile": PROXY_PROFILE,
                "forward_authorization": true,
            })
        } else {
            serde_json::json!({
                "operations": ["http:invoke"],
                "http_forward_profile": PROXY_PROFILE,
            })
        };
        let service = ServiceSpec {
            tenant_id: device.tenant_id,
            device_id: device.id,
            service_id,
            service_type: "http-forward".to_owned(),
            display_name: format!("Synthetic HTTP proxy {}", index + 1),
            capabilities,
            version: 1,
            active: true,
        };
        catalog
            .add_service(&service)
            .await
            .map_err(|error| HarnessError::Redis(format!("adding HTTP proxy service: {error}")))?;
        let grant = GrantSpec {
            tenant_id: device.tenant_id,
            principal_id: principal.id,
            device_id: device.id,
            service_id,
            permissions: PermissionSet {
                operations: BTreeSet::from(["http:invoke".to_owned()]),
            },
            constraints: serde_json::json!({}),
            expires_at: None,
            active: true,
        };
        catalog
            .upsert_grant(&grant)
            .await
            .map_err(|error| HarnessError::Redis(format!("adding HTTP proxy grant: {error}")))?;
        ids[index] = service_id;
    }
    let group_id = Uuid::new_v4();
    let group_service_id = Uuid::new_v4();
    for (index, device) in [&devices[0], &devices[1]].iter().enumerate() {
        let service = ServiceSpec {
            tenant_id: device.tenant_id,
            device_id: device.id,
            service_id: group_service_id,
            service_type: "http-forward".to_owned(),
            display_name: format!("Synthetic HTTP proxy group member {}", index + 1),
            capabilities: serde_json::json!({
                "operations": ["http:invoke"],
                "http_forward_profile": PROXY_PROFILE,
                "exit_node_group_id": group_id.to_string(),
            }),
            version: 1,
            active: true,
        };
        catalog.add_service(&service).await.map_err(|error| {
            HarnessError::Redis(format!("adding HTTP proxy group service: {error}"))
        })?;
        let grant = GrantSpec {
            tenant_id: device.tenant_id,
            principal_id: principal.id,
            device_id: device.id,
            service_id: group_service_id,
            permissions: PermissionSet {
                operations: BTreeSet::from(["http:invoke".to_owned()]),
            },
            constraints: serde_json::json!({}),
            expires_at: None,
            active: true,
        };
        catalog.upsert_grant(&grant).await.map_err(|error| {
            HarnessError::Redis(format!("adding HTTP proxy group grant: {error}"))
        })?;
    }
    Ok(ProxyServices {
        a: ids[0],
        b: ids[1],
        c: ids[2],
        forward: ids[3],
        revocation: ids[4],
        fencing: ids[5],
        group_id,
        group_service_id,
    })
}

async fn exercise_proxy(
    harness: &RunningHarness,
    resources: &mut ProxyResources,
    services: ProxyServices,
    consumer_addr: SocketAddr,
) -> Result<()> {
    let devices = harness.topology.devices_a.get(..2).ok_or_else(|| {
        HarnessError::InvalidInput("HTTP proxy fixture needs two devices".to_owned())
    })?;
    let authorized = harness.topology.consumers_a.first().ok_or_else(|| {
        HarnessError::InvalidInput("HTTP proxy fixture has no consumer".to_owned())
    })?;
    let same_tenant_wrong = harness.topology.consumers_a.get(1).ok_or_else(|| {
        HarnessError::InvalidInput("HTTP proxy fixture has no sibling consumer".to_owned())
    })?;
    let other_tenant = harness.topology.consumers_b.first().ok_or_else(|| {
        HarnessError::InvalidInput("HTTP proxy fixture has no other tenant".to_owned())
    })?;

    exercise_http_open_v1(harness, resources, services, consumer_addr, devices).await?;

    // Check the full default request limit with distinct 64 KiB blocks
    // so that the backend can detect reordered blocks of the same length.
    let mut large = vec![0; 1024 * 1024];
    for (index, chunk) in (0_u8..).zip(large.chunks_mut(64 * 1024)) {
        chunk.fill(index);
        chunk[..REQUEST_BODY.len()].copy_from_slice(REQUEST_BODY);
    }
    for (target, body) in [
        (REQUEST_TARGET, REQUEST_BODY),
        (LARGE_TARGET, large.as_slice()),
    ] {
        let response_a = request_once(
            harness,
            consumer_addr,
            &authorized.name,
            ProxyRequest {
                selector: ProxySelector::Device(devices[0].id),
                service_id: Some(services.a),
                method: Method::POST,
                target,
                body,
                extra_headers: &[],
            },
        )
        .await?;
        require_status(&response_a, StatusCode::OK, "device A proxy response")?;
        require_safe_response_headers(&response_a, "device A proxy response")?;
        // Exercise both directions at the minimum session budget. Packet
        // boundaries must not affect the bytes the caller receives.
        let correct_body = if target == LARGE_TARGET {
            response_a.body.len() == RESPONSE_BODY_LIMIT
                && response_a
                    .body
                    .chunks(body.len())
                    .all(|chunk| chunk == body)
        } else {
            response_a.body.as_slice() == RESPONSE_A
        };
        if !correct_body {
            return Err(HarnessError::Http(
                "device A proxy response body was not fixed-upstream content".to_owned(),
            ));
        }
        let observed_a = resources
            .backend_a
            .as_mut()
            .ok_or_else(|| HarnessError::Process("backend A disappeared".to_owned()))?
            .next()
            .await?;
        assert_observed(&observed_a, "proxy-a", "POST", target, body)?;
    }
    drop(large);

    // A real HTTP/1 caller can finish a body just one byte past the default
    // profile limit and still read the early 413. The relay must refuse this
    // before an owner/tunnel stream or backend request is opened.
    let request_limit = usize::try_from(tunnel_http_forward::proxy::DEFAULT_REQUEST_BYTES)
        .expect("default HTTP proxy request limit fits usize");
    let oversized = vec![0x5a; request_limit + 1];
    let refused = request_once(
        harness,
        consumer_addr,
        &authorized.name,
        ProxyRequest {
            selector: ProxySelector::Device(devices[0].id),
            service_id: Some(services.a),
            method: Method::POST,
            target: "/status",
            body: &oversized,
            extra_headers: &[],
        },
    )
    .await?;
    require_status(
        &refused,
        StatusCode::PAYLOAD_TOO_LARGE,
        "one-byte-over-limit HTTP proxy upload",
    )?;
    let detail = serde_json::from_slice::<serde_json::Value>(&refused.body)
        .map_err(|_| HarnessError::Http("missing oversized-body refusal detail".to_owned()))?;
    if detail["error"]["code"] != "HTTP_BODY_LIMIT"
        || detail["error"]["execution"] != "not_dispatched"
    {
        return Err(HarnessError::Http(
            "oversized HTTP proxy upload did not report an early body-limit refusal".to_owned(),
        ));
    }
    require_backend_quiet(
        resources
            .backend_a
            .as_mut()
            .ok_or_else(|| HarnessError::Process("backend A disappeared".to_owned()))?,
        "oversized HTTP proxy upload",
    )?;

    // Workload credential forwarding is a dual opt-in. The catalog capability
    // and this device's export both have to enable it. The backend sees only
    // the translated sensitive Authorization field and the configured Envoy
    // authority; selectors and the relay bearer never cross the device.
    let forwarded = request_once(
        harness,
        consumer_addr,
        &authorized.name,
        ProxyRequest {
            extra_headers: &[(WORKLOAD_AUTHORIZATION_HEADER, WORKLOAD_AUTHORIZATION)],
            ..ProxyRequest::get(devices[0].id, services.forward, REQUEST_TARGET)
        },
    )
    .await?;
    require_status(
        &forwarded,
        StatusCode::OK,
        "opt-in workload authorization response",
    )?;
    require_safe_response_headers(&forwarded, "opt-in workload authorization response")?;
    if forwarded.body.as_slice() != RESPONSE_A {
        return Err(HarnessError::Http(
            "opt-in workload authorization response body was not fixed-upstream content".to_owned(),
        ));
    }
    let observed_forwarded = resources
        .backend_a
        .as_mut()
        .ok_or_else(|| HarnessError::Process("backend A disappeared".to_owned()))?
        .next()
        .await?;
    assert_workload_observed(&observed_forwarded, "proxy-a", "GET", REQUEST_TARGET, &[])?;

    // The same opted-in service remains usable without the optional workload
    // field, while its fixed virtual Host is still independent of loopback
    // dialing.
    let absent = request_once(
        harness,
        consumer_addr,
        &authorized.name,
        ProxyRequest::get(devices[0].id, services.forward, REQUEST_TARGET),
    )
    .await?;
    require_status(
        &absent,
        StatusCode::OK,
        "absent workload authorization response",
    )?;
    require_safe_response_headers(&absent, "absent workload authorization response")?;
    let observed_absent = resources
        .backend_a
        .as_mut()
        .ok_or_else(|| HarnessError::Process("backend A disappeared".to_owned()))?
        .next()
        .await?;
    assert_observed(&observed_absent, "proxy-a", "GET", REQUEST_TARGET, &[])?;
    assert_envoy_host(&observed_absent)?;

    // A workload credential on a plain service, malformed input, and a
    // duplicate singleton are rejected before the configured backend sees a
    // request. Error paths intentionally keep the token out of diagnostics.
    let disabled = request_once(
        harness,
        consumer_addr,
        &authorized.name,
        ProxyRequest {
            extra_headers: &[(WORKLOAD_AUTHORIZATION_HEADER, WORKLOAD_AUTHORIZATION)],
            ..ProxyRequest::get(devices[0].id, services.a, REQUEST_TARGET)
        },
    )
    .await?;
    require_not_success(&disabled, "disabled workload authorization")?;
    require_backend_quiet(
        resources
            .backend_a
            .as_mut()
            .ok_or_else(|| HarnessError::Process("backend A disappeared".to_owned()))?,
        "disabled workload authorization",
    )?;

    let device_disabled = request_once(
        harness,
        consumer_addr,
        &authorized.name,
        ProxyRequest {
            extra_headers: &[(WORKLOAD_AUTHORIZATION_HEADER, WORKLOAD_AUTHORIZATION)],
            ..ProxyRequest::get(devices[1].id, services.c, REQUEST_TARGET)
        },
    )
    .await?;
    require_not_success(&device_disabled, "device-disabled workload authorization")?;
    require_backend_quiet(
        resources
            .backend_b
            .as_mut()
            .ok_or_else(|| HarnessError::Process("backend B disappeared".to_owned()))?,
        "device-disabled workload authorization",
    )?;

    let malformed = request_once(
        harness,
        consumer_addr,
        &authorized.name,
        ProxyRequest {
            extra_headers: &[(WORKLOAD_AUTHORIZATION_HEADER, "Bearer malformed token")],
            ..ProxyRequest::get(devices[0].id, services.forward, REQUEST_TARGET)
        },
    )
    .await?;
    require_not_success(&malformed, "malformed workload authorization")?;
    require_backend_quiet(
        resources
            .backend_a
            .as_mut()
            .ok_or_else(|| HarnessError::Process("backend A disappeared".to_owned()))?,
        "malformed workload authorization",
    )?;

    let duplicate = request_once(
        harness,
        consumer_addr,
        &authorized.name,
        ProxyRequest {
            extra_headers: &[
                (WORKLOAD_AUTHORIZATION_HEADER, WORKLOAD_AUTHORIZATION),
                (WORKLOAD_AUTHORIZATION_HEADER, WORKLOAD_AUTHORIZATION),
            ],
            ..ProxyRequest::get(devices[0].id, services.forward, REQUEST_TARGET)
        },
    )
    .await?;
    require_not_success(&duplicate, "duplicate workload authorization")?;
    require_backend_quiet(
        resources
            .backend_a
            .as_mut()
            .ok_or_else(|| HarnessError::Process("backend A disappeared".to_owned()))?,
        "duplicate workload authorization",
    )?;

    let response_b = request_once(
        harness,
        consumer_addr,
        &authorized.name,
        ProxyRequest {
            extra_headers: &[("accept", "text/plain")],
            ..ProxyRequest::get(devices[0].id, services.b, REQUEST_TARGET)
        },
    )
    .await?;
    require_status(
        &response_b,
        StatusCode::OK,
        "device A second service response",
    )?;
    require_safe_response_headers(&response_b, "device A second service response")?;
    if response_b.body.as_slice() != RESPONSE_B {
        return Err(HarnessError::Http(
            "device B proxy response body was not fixed-upstream content".to_owned(),
        ));
    }
    let observed_b = resources
        .backend_b
        .as_mut()
        .ok_or_else(|| HarnessError::Process("backend B disappeared".to_owned()))?
        .next()
        .await?;
    assert_observed(&observed_b, "proxy-b", "GET", REQUEST_TARGET, &[])?;

    let catalog = harness.production_catalog()?;
    catalog
        .revoke_grant(
            devices[0].tenant_id,
            authorized.id,
            devices[0].id,
            services.b,
            Utc::now(),
        )
        .await
        .map_err(|error| HarnessError::Redis(format!("revoking HTTP proxy grant: {error}")))?;
    let revoked = request_once(
        harness,
        consumer_addr,
        &authorized.name,
        ProxyRequest::get(devices[0].id, services.b, REQUEST_TARGET),
    )
    .await?;
    require_not_success(&revoked, "revoked service grant")?;
    if resources
        .backend_b
        .as_mut()
        .ok_or_else(|| HarnessError::Process("backend B disappeared".to_owned()))?
        .has_pending()
    {
        return Err(HarnessError::Http(
            "revoked service grant reached the backend".to_owned(),
        ));
    }

    // The second enrolled device uses its own service identifier but the same
    // public path, proving that the device selector is not inferred from the
    // service label and that both clients can share one relay.
    let response_c = request_once(
        harness,
        consumer_addr,
        &authorized.name,
        ProxyRequest::get(devices[1].id, services.c, REQUEST_TARGET),
    )
    .await?;
    require_status(&response_c, StatusCode::OK, "device B proxy response")?;
    require_safe_response_headers(&response_c, "device B proxy response")?;
    if response_c.body.as_slice() != RESPONSE_B {
        return Err(HarnessError::Http(
            "device B proxy response body was not fixed-upstream content".to_owned(),
        ));
    }
    let observed_c = resources
        .backend_b
        .as_mut()
        .ok_or_else(|| HarnessError::Process("backend B disappeared".to_owned()))?
        .next()
        .await?;
    assert_observed(&observed_c, "proxy-b", "GET", REQUEST_TARGET, &[])?;

    // A redirect status is returned as-is. The device never follows it and
    // therefore never creates a second backend request.
    let redirect = request_once(
        harness,
        consumer_addr,
        &authorized.name,
        ProxyRequest::get(devices[0].id, services.a, "/redirect"),
    )
    .await?;
    require_status(&redirect, StatusCode::FOUND, "proxy redirect response")?;
    require_safe_response_headers(&redirect, "proxy redirect response")?;
    if redirect.body.as_slice() != REDIRECT_BODY {
        return Err(HarnessError::Http(
            "proxy redirect response body changed unexpectedly".to_owned(),
        ));
    }
    let observed_redirect = resources
        .backend_a
        .as_mut()
        .ok_or_else(|| HarnessError::Process("backend A disappeared".to_owned()))?
        .next()
        .await?;
    assert_observed(&observed_redirect, "proxy-a", "GET", "/redirect", &[])?;
    if resources
        .backend_a
        .as_mut()
        .ok_or_else(|| HarnessError::Process("backend A disappeared".to_owned()))?
        .has_pending()
    {
        return Err(HarnessError::Http(
            "proxy followed a redirect or retried the backend request".to_owned(),
        ));
    }

    // A same-tenant caller without the service grant and a different-tenant
    // caller are both rejected before the fixed-origin backend sees bytes.
    let sibling = request_once(
        harness,
        consumer_addr,
        &same_tenant_wrong.name,
        ProxyRequest::get(devices[0].id, services.a, "/status"),
    )
    .await?;
    require_not_success(&sibling, "same-tenant unauthorized caller")?;
    let other = request_once(
        harness,
        consumer_addr,
        &other_tenant.name,
        ProxyRequest::get(devices[0].id, services.a, "/status"),
    )
    .await?;
    require_not_success(&other, "cross-tenant unauthorized caller")?;
    let invalid_auth = request_with_auth(
        harness,
        consumer_addr,
        Some("Bearer invalid-http-proxy-token"),
        ProxyRequest::get(devices[0].id, services.a, "/status"),
    )
    .await?;
    require_not_success(&invalid_auth, "invalid bearer token")?;

    // Exact service/device binding is required. Neither cross-device service
    // selection nor the reverse pairing may reach either backend.
    let crossed = request_once(
        harness,
        consumer_addr,
        &authorized.name,
        ProxyRequest::get(devices[0].id, services.c, "/status"),
    )
    .await?;
    require_not_success(&crossed, "cross-device service identity")?;
    let crossed_reverse = request_once(
        harness,
        consumer_addr,
        &authorized.name,
        ProxyRequest::get(devices[1].id, services.a, "/status"),
    )
    .await?;
    require_not_success(&crossed_reverse, "reverse device service identity")?;

    // Routing metadata and destination overrides are relay-consumed or
    // forbidden. Sending an override must fail before the device/backend.
    let override_response = request_once(
        harness,
        consumer_addr,
        &authorized.name,
        ProxyRequest {
            extra_headers: &[
                ("x-destination-host", "127.0.0.1:9"),
                ("x-destination-scheme", "http"),
            ],
            ..ProxyRequest::get(devices[0].id, services.a, "/status")
        },
    )
    .await?;
    if override_response.status != StatusCode::BAD_REQUEST {
        return Err(HarnessError::Http(format!(
            "destination override received {}, expected 400",
            override_response.status
        )));
    }

    exercise_group_proxy(harness, resources, services, consumer_addr).await?;

    // Stop accepting the configured upstream and prove the device reports an
    // unavailable origin without redirecting or retrying another destination.
    resources
        .backend_a
        .as_mut()
        .ok_or_else(|| HarnessError::Process("backend A disappeared".to_owned()))?
        .stop_accepting()
        .await?;
    let unavailable = request_once(
        harness,
        consumer_addr,
        &authorized.name,
        ProxyRequest::get(devices[0].id, services.a, "/status"),
    )
    .await?;
    require_not_success(&unavailable, "unavailable fixed upstream")?;
    if resources
        .backend_a
        .as_mut()
        .ok_or_else(|| HarnessError::Process("backend A disappeared".to_owned()))?
        .has_pending()
    {
        return Err(HarnessError::Http(
            "unavailable upstream unexpectedly produced a backend retry".to_owned(),
        ));
    }

    Ok(())
}

/// Exercise the negotiated one-round-trip opening profile on the same real
/// CloudFront-origin path as the ordinary proxy gate.
///
/// The first bodyless GET is intentionally ordinary: the relay cannot reserve
/// a stream until the exit has returned an `OPENED` anchor. The next eligible
/// GET is sent immediately after that exchange completes and must consume the
/// fresh anchor. A later catalog revocation must still block a new request
/// without dispatch, and reconnecting the device must retire the old session's
/// anchor rather than allowing it to authorize a new stream.
async fn exercise_http_open_v1(
    harness: &RunningHarness,
    resources: &mut ProxyResources,
    services: ProxyServices,
    consumer_addr: SocketAddr,
    devices: &[crate::DeviceFixture],
) -> Result<()> {
    let authorized = harness.topology.consumers_a.first().ok_or_else(|| {
        HarnessError::InvalidInput("HTTP proxy fixture has no http-open caller".to_owned())
    })?;
    let upstream_a = resources
        .backend_a
        .as_ref()
        .ok_or_else(|| HarnessError::Process("HTTP proxy backend A disappeared".to_owned()))?
        .address();
    let upstream_b = resources
        .backend_b
        .as_ref()
        .ok_or_else(|| HarnessError::Process("HTTP proxy backend B disappeared".to_owned()))?
        .address();

    let baseline = proxy_snapshot(resources, "http-open baseline").await?;

    // A fresh session has no opening anchor. Keep this request bodyless and
    // complete before issuing the next eligible request so the following
    // reservation is anchored by this OPENED, never by a later concurrent
    // exchange.
    let first = request_once(
        harness,
        consumer_addr,
        &authorized.name,
        ProxyRequest::get(devices[0].id, services.fencing, REQUEST_TARGET),
    )
    .await?;
    require_status(&first, StatusCode::OK, "http-open ordinary response")?;
    require_safe_response_headers(&first, "http-open ordinary response")?;
    if first.body.as_slice() != RESPONSE_A {
        return Err(HarnessError::Http(
            "http-open ordinary response body was not fixed-upstream content".to_owned(),
        ));
    }
    let observed = resources
        .backend_a
        .as_mut()
        .ok_or_else(|| HarnessError::Process("HTTP proxy backend A disappeared".to_owned()))?
        .next()
        .await?;
    assert_observed(&observed, "proxy-a", "GET", REQUEST_TARGET, &[])?;

    let after_first = proxy_snapshot(resources, "http-open ordinary snapshot").await?;
    if after_first.http_openings[0] != baseline.http_openings[0].saturating_add(1)
        || after_first.http_openings[1] != baseline.http_openings[1]
    {
        return Err(HarnessError::Http(format!(
            "http-open first GET was not ordinary: before={:?} after={:?}",
            baseline.http_openings, after_first.http_openings
        )));
    }

    // Reconnect before using the first session's offer. The replacement
    // session's first request must be ordinary; an old OPENED anchor is bound
    // to the old session and cannot cross the owner/epoch fence.
    resources.disconnect(devices[0].id).await?;
    let edge_addr = resources
        .edge
        .as_ref()
        .map(crate::cloudfront::SyntheticCloudFront::local_addr)
        .ok_or_else(|| HarnessError::Process("HTTP proxy edge disappeared".to_owned()))?;
    let replacement = connect_device(
        harness,
        &devices[0],
        &[
            (services.a, upstream_a, None, true),
            (services.b, upstream_b, None, false),
            (services.group_service_id, upstream_a, None, false),
            (
                services.forward,
                upstream_a,
                Some(ENVOY_HOST.to_owned()),
                true,
            ),
            (services.revocation, upstream_a, None, false),
            (services.fencing, upstream_a, None, false),
        ],
        edge_addr,
    )
    .await?;
    resources.devices.push(replacement);

    // Build a fresh offer on a dedicated service. The first request on the
    // replacement session must be ordinary, proving the old session's anchor
    // did not cross the owner/epoch fence; the next request then consumes this
    // new session's offer.
    let before_reconnect_request =
        proxy_snapshot(resources, "http-open reconnect snapshot").await?;
    let ordinary_started = std::time::Instant::now();
    let ordinary = request_once(
        harness,
        consumer_addr,
        &authorized.name,
        ProxyRequest::get(devices[0].id, services.revocation, REQUEST_TARGET),
    )
    .await?;
    require_status(
        &ordinary,
        StatusCode::OK,
        "http-open revocation ordinary response",
    )?;
    require_safe_response_headers(&ordinary, "http-open revocation ordinary response")?;
    let observed = resources
        .backend_a
        .as_mut()
        .ok_or_else(|| HarnessError::Process("HTTP proxy backend A disappeared".to_owned()))?
        .next()
        .await?;
    assert_observed(&observed, "proxy-a", "GET", REQUEST_TARGET, &[])?;
    let after_reconnect = proxy_snapshot(resources, "http-open fenced-session snapshot").await?;
    if after_reconnect.http_openings[0]
        != before_reconnect_request.http_openings[0].saturating_add(1)
        || after_reconnect.http_openings[1] != before_reconnect_request.http_openings[1]
    {
        return Err(HarnessError::Http(format!(
            "stale http-open anchor crossed a session fence: before={:?} after={:?}",
            before_reconnect_request.http_openings, after_reconnect.http_openings
        )));
    }
    if ordinary_started.elapsed() >= Duration::from_millis(500) {
        return Err(HarnessError::Timeout(
            "http-open reserved GET was not issued within its 500 ms OPENED window".to_owned(),
        ));
    }

    // The reserved OPEN names the prior OPENED.message_id. The relay must
    // perform the same fresh owner-side Redis challenge and the exit must
    // wait for AUTHORIZATION_CONFIRMED before this backend observation can
    // exist.
    let reserved = request_once(
        harness,
        consumer_addr,
        &authorized.name,
        ProxyRequest::get(devices[0].id, services.revocation, REQUEST_TARGET),
    )
    .await?;
    require_status(&reserved, StatusCode::OK, "http-open reserved response")?;
    require_safe_response_headers(&reserved, "http-open reserved response")?;
    let observed = resources
        .backend_a
        .as_mut()
        .ok_or_else(|| HarnessError::Process("HTTP proxy backend A disappeared".to_owned()))?
        .next()
        .await?;
    assert_observed(&observed, "proxy-a", "GET", REQUEST_TARGET, &[])?;
    if resources
        .backend_a
        .as_mut()
        .ok_or_else(|| HarnessError::Process("HTTP proxy backend A disappeared".to_owned()))?
        .has_pending()
    {
        return Err(HarnessError::Http(
            "reserved http-open GET dispatched more than once".to_owned(),
        ));
    }
    let after_reserved = proxy_snapshot(resources, "http-open reserved snapshot").await?;
    if after_reserved.http_openings[0] != after_reconnect.http_openings[0]
        || after_reserved.http_openings[1] != after_reconnect.http_openings[1].saturating_add(1)
    {
        return Err(HarnessError::Http(format!(
            "warm http-open GET did not consume one reserved offer: before={:?} after={:?}",
            after_reconnect.http_openings, after_reserved.http_openings
        )));
    }

    // http-open-renew-v1: that second call had the exit go on making offers.
    // An OPENED's own offer is useless after 500 ms, so a call after a quiet
    // time that is still a reserved one used an offer of the exit's own.
    tokio::time::sleep(QUIET_EXIT).await;
    let warm = request_once(
        harness,
        consumer_addr,
        &authorized.name,
        ProxyRequest::get(devices[0].id, services.revocation, REQUEST_TARGET),
    )
    .await?;
    require_status(&warm, StatusCode::OK, "http-open renewed response")?;
    let observed = resources
        .backend_a
        .as_mut()
        .ok_or_else(|| HarnessError::Process("HTTP proxy backend A disappeared".to_owned()))?
        .next()
        .await?;
    assert_observed(&observed, "proxy-a", "GET", REQUEST_TARGET, &[])?;
    let after_warm = proxy_snapshot(resources, "http-open renewed snapshot").await?;
    if after_warm.http_openings[0] != after_reserved.http_openings[0]
        || after_warm.http_openings[1] != after_reserved.http_openings[1].saturating_add(1)
    {
        return Err(HarnessError::Http(format!(
            "a call to a quiet exit did not use a renewed offer: before={:?} after={:?}",
            after_reserved.http_openings, after_warm.http_openings
        )));
    }

    // Quiet again, so that the owner holds a fresh offer when the grant goes.
    tokio::time::sleep(QUIET_EXIT).await;
    let catalog = harness.production_catalog()?;
    catalog
        .revoke_grant(
            devices[0].tenant_id,
            authorized.id,
            devices[0].id,
            services.revocation,
            Utc::now(),
        )
        .await
        .map_err(|error| HarnessError::Redis(format!("revoking http-open grant: {error}")))?;
    let revoked = request_once(
        harness,
        consumer_addr,
        &authorized.name,
        ProxyRequest::get(devices[0].id, services.revocation, REQUEST_TARGET),
    )
    .await?;
    require_not_success(&revoked, "revoked http-open grant")?;
    if resources
        .backend_a
        .as_mut()
        .ok_or_else(|| HarnessError::Process("HTTP proxy backend A disappeared".to_owned()))?
        .has_pending()
    {
        return Err(HarnessError::Http(
            "revoked http-open grant reached the backend or dispatched twice".to_owned(),
        ));
    }

    Ok(())
}

/// The exit here gives a permission, and so an offer, only 250 ms, and the
/// relay uses an offer for up to 500 ms. A read just before the end runs on
/// the offer. One just after it is refused, opened once more without an
/// offer, and runs once (task row WAIT-05).
async fn exercise_late_offer(
    harness: &RunningHarness,
    resources: &mut ProxyResources,
    services: ProxyServices,
    consumer_addr: SocketAddr,
) -> Result<()> {
    const LIFETIME: Duration = Duration::from_millis(250);
    const TRIES: usize = 10;
    let missing = |what: &str| HarnessError::Process(format!("late offer: no {what}"));
    let device = harness.topology.devices_a.get(1);
    let device = device.ok_or_else(|| missing("second device"))?;
    let caller = harness.topology.consumers_a.first();
    let caller = &caller.ok_or_else(|| missing("caller"))?.name;
    let upstream = resources.backend_b.as_ref();
    let upstream = upstream.ok_or_else(|| missing("backend B"))?.address();
    let edge = resources.edge.as_ref().ok_or_else(|| missing("edge"))?;
    let edge_addr = edge.local_addr();
    let mut connected = resources.devices.iter();
    if connected.any(|connected| connected.device_id == device.id) {
        resources.disconnect(device.id).await?;
    }
    let proxy = HttpProxyConfig {
        upstream: format!("http://{upstream}"),
        ..HttpProxyConfig::default()
    };
    let limits = LimitsConfig {
        grant_timeout_ms: u64::try_from(LIFETIME.as_millis()).unwrap_or(u64::MAX),
        ..LimitsConfig::default()
    };
    let replacement = connect_proxies(
        harness,
        device,
        vec![(services.c, proxy)],
        edge_addr,
        limits,
    )
    .await?;
    resources.devices.push(replacement);

    let (mut before, mut after) = (0, 0);
    // A slow computer can miss either side of the limit. Try again then.
    for _ in 0..TRIES {
        for (pause, late) in [
            (Duration::from_millis(500), false),
            (LIFETIME / 5, false),
            (LIFETIME + Duration::from_millis(60), true),
        ] {
            tokio::time::sleep(pause).await;
            let then = proxy_snapshot(resources, "late offer").await?;
            let request = ProxyRequest::get(device.id, services.c, REQUEST_TARGET);
            let reply = request_once(harness, consumer_addr, caller, request).await?;
            require_status(&reply, StatusCode::OK, "late offer response")?;
            let backend = resources.backend_b.as_mut();
            let backend = backend.ok_or_else(|| missing("backend B"))?;
            let observed = backend.next().await?;
            assert_observed(&observed, "proxy-b", "GET", REQUEST_TARGET, &[])?;
            require_backend_quiet(backend, "a late offer ran the call twice")?;
            let now = proxy_snapshot(resources, "late offer").await?;
            let more = |index: usize| now.http_openings[index] - then.http_openings[index];
            let refused = now.http_open_refusals[0] - then.http_open_refusals[0];
            // Each OPEN on an offer was used, or refused and opened again.
            match (more(0), more(1), refused) {
                (0, 1, 0) if !late => before += 1,
                (1, 1, 1) => after += usize::from(late),
                (1, 0, 0) | (0, 1, 0) => {}
                other => {
                    return Err(HarnessError::Http(format!(
                        "late offer: ordinary, reserved and refused OPENs {other:?}"
                    )));
                }
            }
        }
        if before > 0 && after > 0 {
            return Ok(());
        }
    }
    Err(HarnessError::Timeout(format!(
        "late offer: {before} calls before the end of an offer and {after} after it"
    )))
}

async fn proxy_snapshot(
    resources: &ProxyResources,
    label: &str,
) -> Result<tunnel_relay::RelaySnapshot> {
    resources
        .relay
        .as_ref()
        .ok_or_else(|| HarnessError::Process("HTTP proxy relay disappeared".to_owned()))?
        .snapshot()
        .await
        .map_err(|error| HarnessError::Process(format!("{label}: {error}")))
}

async fn exercise_group_proxy(
    harness: &RunningHarness,
    resources: &mut ProxyResources,
    services: ProxyServices,
    consumer_addr: SocketAddr,
) -> Result<()> {
    let devices = harness.topology.devices_a.get(..2).ok_or_else(|| {
        HarnessError::InvalidInput("HTTP proxy fixture needs two group devices".to_owned())
    })?;
    let authorized = harness.topology.consumers_a.first().ok_or_else(|| {
        HarnessError::InvalidInput("HTTP proxy fixture has no group caller".to_owned())
    })?;
    let same_tenant_wrong = harness.topology.consumers_a.get(1).ok_or_else(|| {
        HarnessError::InvalidInput("HTTP proxy fixture has no group sibling caller".to_owned())
    })?;
    let other_tenant = harness.topology.consumers_b.first().ok_or_else(|| {
        HarnessError::InvalidInput("HTTP proxy fixture has no group tenant-B caller".to_owned())
    })?;

    // The same service UUID is exported by both devices under one active-active
    // group. Two sequential requests must reach both independent fixed origins,
    // while retaining the exact public path and stripping all selectors and
    // credentials before the backend.
    let first = request_once(
        harness,
        consumer_addr,
        &authorized.name,
        ProxyRequest::group_get(services.group_id, services.group_service_id, REQUEST_TARGET),
    )
    .await?;
    require_status(&first, StatusCode::OK, "group first response")?;
    require_safe_response_headers(&first, "group first response")?;
    require_group_body(&first)?;
    let second = request_once(
        harness,
        consumer_addr,
        &authorized.name,
        ProxyRequest::group_get(services.group_id, services.group_service_id, REQUEST_TARGET),
    )
    .await?;
    require_status(&second, StatusCode::OK, "group second response")?;
    require_safe_response_headers(&second, "group second response")?;
    require_group_body(&second)?;

    let observed_a = resources
        .backend_a
        .as_mut()
        .ok_or_else(|| HarnessError::Process("group backend A disappeared".to_owned()))?
        .next()
        .await?;
    let observed_b = resources
        .backend_b
        .as_mut()
        .ok_or_else(|| HarnessError::Process("group backend B disappeared".to_owned()))?
        .next()
        .await?;
    assert_observed(&observed_a, "proxy-a", "GET", REQUEST_TARGET, &[])?;
    assert_observed(&observed_b, "proxy-b", "GET", REQUEST_TARGET, &[])?;
    exercise_group_capacity(
        harness,
        resources,
        services,
        consumer_addr,
        &authorized.name,
        [devices[0].id, devices[1].id],
    )
    .await?;
    if resources
        .backend_a
        .as_mut()
        .ok_or_else(|| HarnessError::Process("group backend A disappeared".to_owned()))?
        .has_pending()
        || resources
            .backend_b
            .as_mut()
            .ok_or_else(|| HarnessError::Process("group backend B disappeared".to_owned()))?
            .has_pending()
    {
        return Err(HarnessError::Http(
            "group routing produced an unexpected extra backend request".to_owned(),
        ));
    }

    let wrong_group = request_once(
        harness,
        consumer_addr,
        &authorized.name,
        ProxyRequest::group_get(Uuid::new_v4(), services.group_service_id, REQUEST_TARGET),
    )
    .await?;
    require_not_success(&wrong_group, "wrong client group")?;
    let wrong_tenant = request_once(
        harness,
        consumer_addr,
        &other_tenant.name,
        ProxyRequest::group_get(services.group_id, services.group_service_id, REQUEST_TARGET),
    )
    .await?;
    require_not_success(&wrong_tenant, "wrong tenant group caller")?;
    let wrong_group_caller = request_once(
        harness,
        consumer_addr,
        &same_tenant_wrong.name,
        ProxyRequest::group_get(services.group_id, services.group_service_id, REQUEST_TARGET),
    )
    .await?;
    require_not_success(&wrong_group_caller, "unauthorized group caller")?;

    // Supplying both selector forms is ambiguous and must not silently prefer
    // one. The reverse combination is checked too, as is a missing service.
    let device_header = devices[0].id.to_string();
    let group_header = services.group_id.to_string();
    let mixed_group = request_once(
        harness,
        consumer_addr,
        &authorized.name,
        ProxyRequest {
            extra_headers: &[("x-exit-node-id", device_header.as_str())],
            ..ProxyRequest::group_get(services.group_id, services.group_service_id, REQUEST_TARGET)
        },
    )
    .await?;
    require_not_success(&mixed_group, "mixed group and device selectors")?;
    let mixed_device = request_once(
        harness,
        consumer_addr,
        &authorized.name,
        ProxyRequest {
            extra_headers: &[("x-exit-node-group-id", group_header.as_str())],
            ..ProxyRequest::get(devices[0].id, services.group_service_id, REQUEST_TARGET)
        },
    )
    .await?;
    require_not_success(&mixed_device, "mixed device and group selectors")?;
    let missing_service = request_once(
        harness,
        consumer_addr,
        &authorized.name,
        ProxyRequest {
            service_id: None,
            ..ProxyRequest::group_get(services.group_id, services.group_service_id, REQUEST_TARGET)
        },
    )
    .await?;
    require_not_success(&missing_service, "missing group service selector")?;
    let unauthorized_service = request_once(
        harness,
        consumer_addr,
        &authorized.name,
        ProxyRequest::group_get(services.group_id, services.a, REQUEST_TARGET),
    )
    .await?;
    require_not_success(&unauthorized_service, "unauthorized group service")?;
    if resources
        .backend_a
        .as_mut()
        .ok_or_else(|| HarnessError::Process("group backend A disappeared".to_owned()))?
        .has_pending()
        || resources
            .backend_b
            .as_mut()
            .ok_or_else(|| HarnessError::Process("group backend B disappeared".to_owned()))?
            .has_pending()
    {
        return Err(HarnessError::Http(
            "rejected group selectors reached a backend".to_owned(),
        ));
    }

    // Keep both members visible and online. The second member has a live
    // grant but no permission to invoke this service. Neither turn may
    // dispatch to it. An explicit selection must also be refused.
    let catalog = harness.production_catalog()?;
    let mut member_b = GrantSpec {
        tenant_id: devices[1].tenant_id,
        principal_id: authorized.id,
        device_id: devices[1].id,
        service_id: services.group_service_id,
        permissions: PermissionSet {
            operations: BTreeSet::new(),
        },
        constraints: serde_json::json!({}),
        expires_at: None,
        active: true,
    };
    catalog
        .upsert_grant(&member_b)
        .await
        .map_err(|error| HarnessError::Redis(format!("limiting second member: {error}")))?;
    let denied = request_once(
        harness,
        consumer_addr,
        &authorized.name,
        ProxyRequest::get(member_b.device_id, member_b.service_id, REQUEST_TARGET),
    )
    .await?;
    require_refusal(&denied, StatusCode::FORBIDDEN, "FORBIDDEN")?;
    for _ in 0..2 {
        let permitted = request_once(
            harness,
            consumer_addr,
            &authorized.name,
            ProxyRequest::group_get(services.group_id, member_b.service_id, REQUEST_TARGET),
        )
        .await?;
        require_status(&permitted, StatusCode::OK, "group permission change")?;
        if permitted.body.as_slice() != RESPONSE_A {
            return Err(HarnessError::Http(
                "group selected an unauthorized member".to_owned(),
            ));
        }
        let observed = resources
            .backend_a
            .as_mut()
            .ok_or_else(|| HarnessError::Process("missing first member".to_owned()))?
            .next()
            .await?;
        assert_observed(&observed, "proxy-a", "GET", REQUEST_TARGET, &[])?;
    }
    member_b
        .permissions
        .operations
        .insert("http:invoke".to_owned());
    catalog
        .upsert_grant(&member_b)
        .await
        .map_err(|error| HarnessError::Redis(format!("restoring second member: {error}")))?;

    // Stop the second device through its normal connection handle while both
    // members are full and a group call waits. The slots that the second
    // member frees must not take the call. It goes to the first member.
    let call = |target| request_once(harness, consumer_addr, &authorized.name, target);
    let held = |device: &crate::DeviceFixture| {
        call(ProxyRequest::get(
            device.id,
            services.group_service_id,
            HELD_TARGET,
        ))
    };
    let (_held_a, _held_b, waited) = tokio::join!(held(&devices[0]), held(&devices[1]), async {
        let missing = || HarnessError::Process("missing group backend".to_owned());
        let release_a = resources
            .backend_a
            .as_mut()
            .ok_or_else(missing)?
            .held_response("proxy-a")
            .await?;
        // Keep this gate closed until the second member has gone.
        let release_b = resources
            .backend_b
            .as_mut()
            .ok_or_else(missing)?
            .held_response("proxy-b")
            .await?;
        let (waited, ()) = tokio::try_join!(
            call(ProxyRequest::group_get(
                services.group_id,
                services.group_service_id,
                REQUEST_TARGET,
            )),
            async {
                tokio::time::sleep(HELD_CALL_WAIT).await;
                resources.disconnect(devices[1].id).await?;
                let _ = release_a.send(());
                Ok(())
            }
        )?;
        drop(release_b);
        Ok::<_, HarnessError>(waited)
    });
    let waited = waited?;
    require_status(&waited, StatusCode::OK, "group call that lost an exit")?;
    let observed = resources
        .backend_a
        .as_mut()
        .ok_or_else(|| HarnessError::Process("missing first member".to_owned()))?
        .next()
        .await?;
    assert_observed(&observed, "proxy-a", "GET", REQUEST_TARGET, &[])?;
    let failover = request_once(
        harness,
        consumer_addr,
        &authorized.name,
        ProxyRequest::group_get(services.group_id, services.group_service_id, REQUEST_TARGET),
    )
    .await?;
    require_status(&failover, StatusCode::OK, "group remaining member response")?;
    require_safe_response_headers(&failover, "group remaining member response")?;
    if failover.body.as_slice() != RESPONSE_A {
        return Err(HarnessError::Http(
            "group remaining member did not serve its fixed origin".to_owned(),
        ));
    }
    let observed_failover = resources
        .backend_a
        .as_mut()
        .ok_or_else(|| HarnessError::Process("group backend A disappeared".to_owned()))?
        .next()
        .await?;
    assert_observed(&observed_failover, "proxy-a", "GET", REQUEST_TARGET, &[])?;
    if resources
        .backend_b
        .as_mut()
        .ok_or_else(|| HarnessError::Process("group backend B disappeared".to_owned()))?
        .has_pending()
    {
        return Err(HarnessError::Http(
            "group disconnected member received a request".to_owned(),
        ));
    }

    // The authorized but disconnected second member still belongs to the
    // group. Distinguish an offline group from one with no visible grants.
    //
    // Revoke the first member's grant while a call waits for its only slot.
    // The slot comes free in time, but the call must not reach the origin.
    let origin_a = resources
        .backend_a
        .as_mut()
        .ok_or_else(|| HarnessError::Process("group backend A disappeared".to_owned()))?;
    let pinned = |target| {
        request_once(
            harness,
            consumer_addr,
            &authorized.name,
            ProxyRequest::get(devices[0].id, services.group_service_id, target),
        )
    };
    // The revocation may also end the held call. Only its slot matters here.
    let (_held, waited) = tokio::join!(pinned(HELD_TARGET), async {
        let release = origin_a.held_response("proxy-a").await?;
        let (waited, ()) = tokio::try_join!(pinned(REQUEST_TARGET), async {
            tokio::time::sleep(HELD_CALL_WAIT).await;
            catalog
                .revoke_grant(
                    devices[0].tenant_id,
                    authorized.id,
                    devices[0].id,
                    services.group_service_id,
                    Utc::now(),
                )
                .await
                .map_err(|error| {
                    HarnessError::Redis(format!("revoking HTTP proxy group grant: {error}"))
                })?;
            let _ = release.send(());
            Ok(())
        })?;
        Ok::<_, HarnessError>(waited)
    });
    let waited = waited?;
    require_not_success(&waited, "grant revoked during a wait")?;
    if waited.status == StatusCode::TOO_MANY_REQUESTS || origin_a.has_pending() {
        return Err(HarnessError::Http(format!(
            "a call whose grant was revoked during its wait got {}",
            waited.status
        )));
    }
    let offline = request_once(
        harness,
        consumer_addr,
        &authorized.name,
        ProxyRequest::group_get(services.group_id, services.group_service_id, REQUEST_TARGET),
    )
    .await?;
    require_refusal(&offline, StatusCode::SERVICE_UNAVAILABLE, "DEVICE_OFFLINE")?;
    catalog
        .revoke_grant(
            member_b.tenant_id,
            member_b.principal_id,
            member_b.device_id,
            member_b.service_id,
            Utc::now(),
        )
        .await
        .map_err(|error| HarnessError::Redis(format!("revoking offline member: {error}")))?;
    let empty = request_once(
        harness,
        consumer_addr,
        &authorized.name,
        ProxyRequest::group_get(services.group_id, services.group_service_id, REQUEST_TARGET),
    )
    .await?;
    require_refusal(&empty, StatusCode::NOT_FOUND, "NOT_FOUND")?;
    if resources
        .backend_a
        .as_mut()
        .ok_or_else(|| HarnessError::Process("group backend A disappeared".to_owned()))?
        .has_pending()
        || resources
            .backend_b
            .as_mut()
            .ok_or_else(|| HarnessError::Process("group backend B disappeared".to_owned()))?
            .has_pending()
    {
        return Err(HarnessError::Http(
            "empty client group reached a backend".to_owned(),
        ));
    }
    Ok(())
}

/// How long a waiting call is left in the queue before its slot comes free.
/// The relay refuses it after one second.
const HELD_CALL_WAIT: Duration = Duration::from_millis(200);

/// Wait for the origin to acknowledge each held request. No timer decides
/// whether an owner is full. Its response cannot finish until we release it.
async fn exercise_group_capacity(
    harness: &RunningHarness,
    resources: &mut ProxyResources,
    services: ProxyServices,
    consumer_addr: SocketAddr,
    subject: &str,
    [a, b]: [Uuid; 2],
) -> Result<()> {
    let service = services.group_service_id;
    let (Some(origin_a), Some(origin_b)) = (&mut resources.backend_a, &mut resources.backend_b)
    else {
        return Err(HarnessError::Process("missing group backend".to_owned()));
    };
    let request = |target| request_once(harness, consumer_addr, subject, target);
    let hold = |device| async move {
        let response = request(ProxyRequest::get(device, service, HELD_TARGET)).await?;
        require_status(&response, StatusCode::OK, "held response")?;
        require_group_body(&response)
    };
    let post = || ProxyRequest {
        method: Method::POST,
        body: REQUEST_BODY,
        ..ProxyRequest::group_get(services.group_id, service, REQUEST_TARGET)
    };

    tokio::try_join!(hold(a), async {
        let release_a = origin_a.held_response("proxy-a").await?;
        let pinned = request(ProxyRequest::get(a, service, REQUEST_TARGET)).await?;
        require_admission_limit(&pinned)?;
        // Either device may be first in UUID order. Two turns force an
        // ordinary round robin to pick A at least once.
        for _ in 0..2 {
            let response = request(post()).await?;
            require_status(&response, StatusCode::OK, "group with one busy owner")?;
            if response.body != RESPONSE_B {
                return Err(HarnessError::Http(
                    "unexpected group destination".to_owned(),
                ));
            }
            assert_observed(
                &origin_b.next().await?,
                "proxy-b",
                "POST",
                REQUEST_TARGET,
                REQUEST_BODY,
            )?;
        }
        tokio::try_join!(hold(b), async {
            let release_b = origin_b.held_response("proxy-b").await?;
            require_admission_limit(&request(post()).await?)?;
            // A slot that comes free within the wait serves the call instead.
            let (waited, ()) = tokio::try_join!(request(post()), async {
                tokio::time::sleep(HELD_CALL_WAIT).await;
                release_b
                    .send(())
                    .map_err(|()| HarnessError::Http("held B response lost".to_owned()))
            })?;
            require_status(&waited, StatusCode::OK, "group call that waited")?;
            if waited.body != RESPONSE_B {
                return Err(HarnessError::Http(
                    "a waiting group call reached a full exit".to_owned(),
                ));
            }
            assert_observed(
                &origin_b.next().await?,
                "proxy-b",
                "POST",
                REQUEST_TARGET,
                REQUEST_BODY,
            )
        })?;
        let (waited, ()) = tokio::try_join!(
            request(ProxyRequest::get(a, service, REQUEST_TARGET)),
            async {
                tokio::time::sleep(HELD_CALL_WAIT).await;
                release_a
                    .send(())
                    .map_err(|()| HarnessError::Http("held A response lost".to_owned()))
            }
        )?;
        require_status(&waited, StatusCode::OK, "pinned call that waited")
    })?;
    assert_observed(
        &origin_a.next().await?,
        "proxy-a",
        "GET",
        REQUEST_TARGET,
        &[],
    )
}

fn require_admission_limit(response: &ConsumerResponse) -> Result<()> {
    require_refusal(response, StatusCode::TOO_MANY_REQUESTS, "ADMISSION_LIMIT")
}

fn require_refusal(response: &ConsumerResponse, status: StatusCode, code: &str) -> Result<()> {
    require_status(response, status, code)?;
    let body = serde_json::from_slice::<serde_json::Value>(&response.body)
        .map_err(|_| HarnessError::Http(format!("missing {code} refusal")))?;
    if body["code"] != code || body["execution"] != "not_dispatched" {
        return Err(HarnessError::Http(format!("unexpected {code} outcome")));
    }
    Ok(())
}

fn require_group_body(response: &ConsumerResponse) -> Result<()> {
    if response.body.as_slice() != RESPONSE_A && response.body.as_slice() != RESPONSE_B {
        return Err(HarnessError::Http(
            "group response did not come from a configured member".to_owned(),
        ));
    }
    Ok(())
}

fn assert_observed(
    observed: &ObservedRequest,
    backend: &str,
    method: &str,
    target: &str,
    body: &[u8],
) -> Result<()> {
    if observed.backend != backend
        || observed.method != method
        || observed.target != target
        || observed.body != body
        || observed.authorization != AuthorizationObservation::Missing
        || observed.forbidden_headers
    {
        return Err(HarnessError::Http(format!(
            "backend observation mismatch for {backend}: shape_or_policy_mismatch"
        )));
    }
    Ok(())
}

fn assert_workload_observed(
    observed: &ObservedRequest,
    backend: &str,
    method: &str,
    target: &str,
    body: &[u8],
) -> Result<()> {
    if observed.backend != backend
        || observed.method != method
        || observed.target != target
        || observed.body != body
        || observed.authorization != AuthorizationObservation::Workload
        || observed.host.as_deref() != Some(ENVOY_HOST)
        || observed.forbidden_headers
    {
        return Err(HarnessError::Http(
            "backend did not receive the opted-in workload authorization and Host".to_owned(),
        ));
    }
    Ok(())
}

fn assert_envoy_host(observed: &ObservedRequest) -> Result<()> {
    if observed.host.as_deref() != Some(ENVOY_HOST) {
        return Err(HarnessError::Http(
            "backend did not receive the configured Envoy Host".to_owned(),
        ));
    }
    Ok(())
}

fn require_backend_quiet(backend: &mut Backend, context: &str) -> Result<()> {
    if backend.has_pending() {
        return Err(HarnessError::Http(format!("{context} reached the backend")));
    }
    Ok(())
}

fn require_status(response: &ConsumerResponse, expected: StatusCode, context: &str) -> Result<()> {
    if response.status != expected {
        return Err(HarnessError::Http(format!(
            "{context} received {}, expected {expected}",
            response.status
        )));
    }
    Ok(())
}

fn require_safe_response_headers(response: &ConsumerResponse, context: &str) -> Result<()> {
    if response.headers.contains_key(header::LOCATION)
        || response.headers.contains_key(header::SET_COOKIE)
    {
        return Err(HarnessError::Http(format!(
            "{context} exposed redirect or cookie metadata"
        )));
    }
    Ok(())
}

fn require_not_success(response: &ConsumerResponse, context: &str) -> Result<()> {
    if response.status.is_success() {
        return Err(HarnessError::Http(format!(
            "{context} unexpectedly received success"
        )));
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum ProxySelector {
    Device(Uuid),
    Group(Uuid),
}

struct ProxyRequest<'a> {
    selector: ProxySelector,
    service_id: Option<Uuid>,
    method: Method,
    target: &'a str,
    body: &'a [u8],
    extra_headers: &'a [(&'a str, &'a str)],
}

impl<'a> ProxyRequest<'a> {
    fn get(device_id: Uuid, service_id: Uuid, target: &'a str) -> Self {
        Self {
            selector: ProxySelector::Device(device_id),
            service_id: Some(service_id),
            method: Method::GET,
            target,
            body: &[],
            extra_headers: &[],
        }
    }

    fn group_get(group_id: Uuid, service_id: Uuid, target: &'a str) -> Self {
        Self {
            selector: ProxySelector::Group(group_id),
            service_id: Some(service_id),
            method: Method::GET,
            target,
            body: &[],
            extra_headers: &[],
        }
    }
}

async fn request_once(
    harness: &RunningHarness,
    consumer_addr: SocketAddr,
    subject: &str,
    request: ProxyRequest<'_>,
) -> Result<ConsumerResponse> {
    let token = harness.oidc.issue_with(
        subject,
        OidcTokenOptions {
            expires_in: SCENARIO_TIMEOUT + Duration::from_secs(30),
            scope: Some("echo:invoke http:invoke".to_owned()),
            ..OidcTokenOptions::default()
        },
    )?;
    let authorization = format!("Bearer {token}");
    request_with_auth(harness, consumer_addr, Some(&authorization), request).await
}

async fn request_with_auth(
    harness: &RunningHarness,
    consumer_addr: SocketAddr,
    authorization: Option<&str>,
    request: ProxyRequest<'_>,
) -> Result<ConsumerResponse> {
    let ProxyRequest {
        selector,
        service_id,
        method,
        target,
        body,
        extra_headers,
    } = request;
    let (mut sender, task) =
        connect_consumer(consumer_addr, &harness.pki.server_ca.certificate_der).await?;
    let mut builder = Request::builder().method(method).uri(target);
    let headers = builder
        .headers_mut()
        .ok_or_else(|| HarnessError::Http("consumer request headers unavailable".to_owned()))?;
    if let Some(authorization) = authorization {
        headers.insert(
            header::AUTHORIZATION,
            authorization.parse().map_err(|error| {
                HarnessError::Http(format!("consumer authorization header: {error}"))
            })?,
        );
    }
    match selector {
        ProxySelector::Device(device_id) => {
            headers.insert(
                tunnel_http_forward::proxy::EXIT_NODE_ID,
                device_id.to_string().parse().map_err(|error| {
                    HarnessError::Http(format!("consumer client header: {error}"))
                })?,
            );
        }
        ProxySelector::Group(group_id) => {
            headers.insert(
                "x-exit-node-group-id",
                group_id.to_string().parse().map_err(|error| {
                    HarnessError::Http(format!("consumer group header: {error}"))
                })?,
            );
        }
    }
    if let Some(service_id) = service_id {
        headers.insert(
            tunnel_http_forward::proxy::SERVICE_ID,
            service_id
                .to_string()
                .parse()
                .map_err(|error| HarnessError::Http(format!("consumer service header: {error}")))?,
        );
    }
    for (name, value) in extra_headers {
        headers.append(
            http::header::HeaderName::from_bytes(name.as_bytes())
                .map_err(|error| HarnessError::Http(format!("consumer header name: {error}")))?,
            http::HeaderValue::from_str(value)
                .map_err(|error| HarnessError::Http(format!("consumer header value: {error}")))?,
        );
    }
    let request = builder
        .body(Full::new(Bytes::copy_from_slice(body)))
        .map_err(|error| HarnessError::Http(format!("building consumer request: {error}")))?;
    let started = tokio::time::Instant::now();
    let response = timeout(IO_TIMEOUT, sender.send_request(request))
        .await
        .map_err(|_| {
            HarnessError::Timeout(format!(
                "HTTP proxy consumer request timed out before headers: request_bytes={}",
                body.len()
            ))
        })?
        .map_err(|error| HarnessError::Http(format!("HTTP proxy consumer request: {error}")))?;
    let headers_ms = started.elapsed().as_millis();
    let status = response.status();
    let headers = response.headers().clone();
    let mut received = 0;
    let response_body =
        Limited::new(response.into_body(), RESPONSE_BODY_LIMIT).map_frame(|frame| {
            if let Some(data) = frame.data_ref() {
                received += data.len();
            }
            frame
        });
    let result = timeout(IO_TIMEOUT, response_body.collect()).await;
    let body = result
        .map_err(|_| {
            HarnessError::Timeout(format!(
                "HTTP proxy response timed out: status={} request_bytes={} headers_ms={headers_ms} response_bytes={received}",
                status.as_u16(),
                body.len()
            ))
        })?
        .map_err(|error| HarnessError::Http(format!("reading HTTP proxy response: {error}")))?
        .to_bytes()
        .to_vec();
    task.abort();
    let _ = task.await;
    Ok(ConsumerResponse {
        status,
        headers,
        body,
    })
}

async fn connect_consumer(
    address: SocketAddr,
    ca_der: &[u8],
) -> Result<(
    hyper::client::conn::http1::SendRequest<Full<Bytes>>,
    JoinHandle<()>,
)> {
    let tls = connect_consumer_tls(address, ca_der).await?;
    let (sender, connection) = http1::handshake(TokioIo::new(tls))
        .await
        .map_err(|error| HarnessError::Http(format!("consumer HTTP handshake: {error}")))?;
    let task = tokio::spawn(async move {
        let _ = connection.await;
    });
    Ok((sender, task))
}

async fn connect_consumer_tls(
    address: SocketAddr,
    ca_der: &[u8],
) -> Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(ca_der.to_vec()))
        .map_err(|error| HarnessError::Http(format!("consumer CA: {error}")))?;
    let config = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|error| HarnessError::Http(format!("consumer TLS versions: {error}")))?
    .with_root_certificates(roots)
    .with_no_client_auth();
    let tcp = TcpStream::connect(address)
        .await
        .map_err(HarnessError::Io)?;
    let name = rustls::pki_types::ServerName::try_from("localhost".to_owned())
        .map_err(|error| HarnessError::Http(format!("consumer server name: {error}")))?;
    TlsConnector::from(Arc::new(config))
        .connect(name, tcp)
        .await
        .map_err(|error| HarnessError::Http(format!("consumer TLS handshake: {error}")))
}

async fn connect_device(
    harness: &RunningHarness,
    device: &crate::DeviceFixture,
    services: &[(Uuid, SocketAddr, Option<String>, bool)],
    edge_addr: SocketAddr,
) -> Result<ConnectedDevice> {
    let proxies = services
        .iter()
        .map(
            |(service_id, upstream, host_header, forward_authorization)| {
                let proxy = HttpProxyConfig {
                    upstream: format!("http://{upstream}"),
                    host_header: host_header.clone(),
                    forward_authorization: *forward_authorization,
                    ..HttpProxyConfig::default()
                };
                (*service_id, proxy)
            },
        )
        .collect();
    let limits = LimitsConfig::default();
    connect_proxies(harness, device, proxies, edge_addr, limits).await
}

async fn connect_proxies(
    harness: &RunningHarness,
    device: &crate::DeviceFixture,
    proxies: Vec<(Uuid, HttpProxyConfig)>,
    edge_addr: SocketAddr,
    limits: LimitsConfig,
) -> Result<ConnectedDevice> {
    let directory = tempfile::tempdir().map_err(HarnessError::Io)?;
    let certificate = directory.path().join("device-cert.pem");
    let key = directory.path().join("device-key.pem");
    let server_ca = directory.path().join("server-ca.pem");
    std::fs::write(&certificate, &device.certificate.certificate_pem).map_err(HarnessError::Io)?;
    std::fs::write(&key, &device.certificate.private_key_pem).map_err(HarnessError::Io)?;
    std::fs::write(&server_ca, &harness.pki.server_ca.certificate_pem).map_err(HarnessError::Io)?;
    for path in [&certificate, &key, &server_ca] {
        crate::c11_capture::record_sentinel("filesystem_path", path.to_string_lossy().as_bytes())?;
    }
    let mut exports = std::collections::BTreeMap::new();
    for (service_id, proxy) in proxies {
        exports.insert(
            service_id.to_string(),
            LocalExport {
                kind: LocalExportKind::HttpForward,
                device_canary: None,
                mcp: None,
                acp: None,
                cua: None,
                fs: None,
                proxy: Some(proxy),
            },
        );
    }
    let config = ConnectConfig {
        device_id: device.id.to_string(),
        relay_url: format!("wss://localhost:{}/v1/tunnel/control", edge_addr.port()),
        gateway_credential_file: None,
        viewer_mtls: None,
        credentials: CredentialConfig {
            client_certificate: certificate,
            client_key: key,
            server_ca,
            key_policy: Default::default(),
            pinned: None,
        },
        exports,
        limits,
        rotation: Default::default(),
        reconnect: Default::default(),
        supervisor: Default::default(),
        connection: Default::default(),
    };
    config.validate().map_err(|error| {
        HarnessError::InvalidInput(format!("HTTP proxy device config: {error}"))
    })?;
    let mut handle = timeout(
        STARTUP_TIMEOUT,
        tunnel_exit_node::connect(ConnectOptions::new(config)),
    )
    .await
    .map_err(|_| HarnessError::Timeout("HTTP proxy device startup timed out".to_owned()))?
    .map_err(|error| HarnessError::Process(format!("HTTP proxy device startup: {error}")))?;
    timeout(STARTUP_TIMEOUT, handle.wait_ready())
        .await
        .map_err(|_| HarnessError::Timeout("HTTP proxy device readiness timed out".to_owned()))?
        .map_err(|error| HarnessError::Process(format!("HTTP proxy device readiness: {error}")))?;
    Ok(ConnectedDevice {
        device_id: device.id,
        handle,
        _directory: directory,
    })
}

#[derive(Default)]
struct ProxyResources {
    backend_a: Option<Backend>,
    backend_b: Option<Backend>,
    relay: Option<RunningRelay>,
    edge: Option<crate::cloudfront::SyntheticCloudFront>,
    devices: Vec<ConnectedDevice>,
}

impl ProxyResources {
    // Reconnection changes vector order. Always stop the selected identity.
    async fn disconnect(&mut self, id: Uuid) -> Result<()> {
        let index = self
            .devices
            .iter()
            .position(|device| device.device_id == id)
            .ok_or_else(|| HarnessError::Process("HTTP proxy exit disappeared".to_owned()))?;
        self.devices.swap_remove(index).shutdown().await
    }

    async fn shutdown(&mut self) -> Result<()> {
        let mut errors = Vec::new();
        while let Some(device) = self.devices.pop() {
            if let Err(error) = device.shutdown().await {
                errors.push(error.to_string());
            }
        }
        if let Some(edge) = self.edge.take() {
            match timeout(CLEANUP_TIMEOUT, edge.shutdown()).await {
                Ok(Ok(())) => {}
                Ok(Err(error)) => errors.push(error.to_string()),
                Err(_) => errors.push("HTTP proxy CloudFront edge cleanup timed out".to_owned()),
            }
        }
        if let Some(relay) = self.relay.take() {
            let endpoints = [relay.device_addr, relay.consumer_addr];
            if let Err(error) = relay.shutdown().await {
                errors.push(format!("HTTP proxy relay cleanup: {error}"));
            }
            for endpoint in endpoints {
                let _ = crate::c11_capture::retire_sentinel(
                    "private_endpoint",
                    endpoint.to_string().as_bytes(),
                );
            }
        }
        for backend in [&mut self.backend_a, &mut self.backend_b] {
            if let Some(backend) = backend.as_mut()
                && let Err(error) = backend.shutdown().await
            {
                errors.push(error.to_string());
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(HarnessError::Process(errors.join("; ")))
        }
    }
}

struct ConnectedDevice {
    device_id: Uuid,
    handle: ConnectionHandle,
    _directory: TempDir,
}

impl ConnectedDevice {
    async fn shutdown(self) -> Result<()> {
        timeout(STARTUP_TIMEOUT, self.handle.stop())
            .await
            .map_err(|_| HarnessError::Timeout("HTTP proxy device cleanup timed out".to_owned()))?
            .map_err(|error| HarnessError::Process(format!("HTTP proxy device cleanup: {error}")))
    }
}

#[derive(Debug)]
struct ObservedRequest {
    backend: &'static str,
    method: String,
    target: String,
    body: Vec<u8>,
    authorization: AuthorizationObservation,
    host: Option<String>,
    forbidden_headers: bool,
    release: Option<tokio::sync::oneshot::Sender<()>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AuthorizationObservation {
    Missing,
    Workload,
    Other,
}

struct Backend {
    address: SocketAddr,
    cancel: CancellationToken,
    task: Option<JoinHandle<()>>,
    observations: tokio::sync::mpsc::Receiver<ObservedRequest>,
}

impl Backend {
    async fn start(backend: &'static str, response_body: &'static [u8]) -> Result<Self> {
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .map_err(HarnessError::Io)?;
        let address = listener.local_addr().map_err(HarnessError::Io)?;
        crate::c11_capture::record_sentinel("private_endpoint", address.to_string().as_bytes())?;
        let (sender, observations) = tokio::sync::mpsc::channel(8);
        let cancel = CancellationToken::new();
        let task = tokio::spawn(run_backend(
            listener,
            backend,
            response_body,
            sender,
            cancel.clone(),
        ));
        Ok(Self {
            address,
            cancel,
            task: Some(task),
            observations,
        })
    }

    fn address(&self) -> SocketAddr {
        self.address
    }

    async fn next(&mut self) -> Result<ObservedRequest> {
        timeout(IO_TIMEOUT, self.observations.recv())
            .await
            .map_err(|_| {
                HarnessError::Timeout("HTTP proxy backend did not receive request".to_owned())
            })?
            .ok_or_else(|| {
                HarnessError::Http("HTTP proxy backend stopped before request".to_owned())
            })
    }

    async fn held_response(&mut self, backend: &str) -> Result<tokio::sync::oneshot::Sender<()>> {
        let observed = self.next().await?;
        assert_observed(&observed, backend, "GET", HELD_TARGET, &[])?;
        observed
            .release
            .ok_or_else(|| HarnessError::Http("missing response gate".to_owned()))
    }

    fn has_pending(&mut self) -> bool {
        self.observations.try_recv().is_ok()
    }

    async fn stop_accepting(&mut self) -> Result<()> {
        self.cancel.cancel();
        self.join().await
    }

    async fn shutdown(&mut self) -> Result<()> {
        self.cancel.cancel();
        let result = self.join().await;
        let _ = crate::c11_capture::retire_sentinel(
            "private_endpoint",
            self.address.to_string().as_bytes(),
        );
        result
    }

    async fn join(&mut self) -> Result<()> {
        let Some(mut task) = self.task.take() else {
            return Ok(());
        };
        match timeout(CLEANUP_TIMEOUT, &mut task).await {
            Ok(_) => Ok(()),
            Err(_) => {
                task.abort();
                let _ = task.await;
                Err(HarnessError::Timeout(
                    "HTTP proxy backend cleanup timed out".to_owned(),
                ))
            }
        }
    }
}

impl Drop for Backend {
    fn drop(&mut self) {
        self.cancel.cancel();
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

async fn run_backend(
    listener: TcpListener,
    backend: &'static str,
    response_body: &'static [u8],
    observations: tokio::sync::mpsc::Sender<ObservedRequest>,
    cancel: CancellationToken,
) {
    loop {
        let accepted = tokio::select! {
            () = cancel.cancelled() => break,
            result = listener.accept() => result,
        };
        let Ok((stream, _)) = accepted else { break };
        serve_backend_connection(stream, backend, response_body, observations.clone()).await;
    }
}

async fn serve_backend_connection(
    stream: TcpStream,
    backend: &'static str,
    response_body: &'static [u8],
    observations: tokio::sync::mpsc::Sender<ObservedRequest>,
) {
    let service = service_fn(move |request: Request<Incoming>| {
        let observations = observations.clone();
        async move {
            let (parts, body) = request.into_parts();
            let target = parts
                .uri
                .path_and_query()
                .map(|path| path.as_str().to_owned())
                .unwrap_or_else(|| "/".to_owned());
            let method = parts.method.to_string();
            let mut authorization_values = parts.headers.get_all(header::AUTHORIZATION).iter();
            let authorization = match authorization_values.next() {
                None => AuthorizationObservation::Missing,
                Some(value)
                    if authorization_values.next().is_none()
                        && value.to_str().ok() == Some(WORKLOAD_AUTHORIZATION) =>
                {
                    AuthorizationObservation::Workload
                }
                Some(_) => AuthorizationObservation::Other,
            };
            let host = parts
                .headers
                .get(header::HOST)
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned);
            let forbidden_names: HashSet<&str> = [
                "x-authorization",
                "x-exit-node-id",
                "x-exit-node-group-id",
                "x-service-id",
                "x-destination-host",
                "x-destination-scheme",
                "x-agent-tunnel-owner",
                "x-agent-tunnel-principal-binding",
                "cookie",
                "proxy-authorization",
            ]
            .into_iter()
            .collect();
            let forbidden_headers = parts
                .headers
                .keys()
                .any(|name| forbidden_names.contains(name.as_str()));
            let body = match Limited::new(body, BACKEND_BODY_LIMIT).collect().await {
                Ok(body) => body.to_bytes().to_vec(),
                Err(_) => {
                    let mut response =
                        Response::new(Full::new(Bytes::from_static(b"body too large")));
                    *response.status_mut() = StatusCode::PAYLOAD_TOO_LARGE;
                    return Ok::<_, Infallible>(response);
                }
            };
            let (status, bytes) = match target.as_str() {
                LARGE_TARGET if body.len() == 1024 * 1024 => {
                    (StatusCode::OK, Bytes::from(body.repeat(4)))
                }
                "/redirect" => (StatusCode::FOUND, Bytes::from_static(REDIRECT_BODY)),
                _ => (StatusCode::OK, Bytes::from_static(response_body)),
            };
            let (release, wait) = (target == HELD_TARGET)
                .then(tokio::sync::oneshot::channel)
                .unzip();
            let _ = observations
                .send(ObservedRequest {
                    backend,
                    method,
                    target: target.clone(),
                    body,
                    authorization,
                    host,
                    forbidden_headers,
                    release,
                })
                .await;
            if let Some(wait) = wait {
                let _ = timeout(IO_TIMEOUT, wait).await;
            }
            let mut response = Response::new(Full::new(bytes));
            *response.status_mut() = status;
            response.headers_mut().insert(
                header::CONTENT_TYPE,
                http::HeaderValue::from_static("text/plain"),
            );
            Ok::<_, Infallible>(response)
        }
    });
    let _ = server_http1::Builder::new()
        .serve_connection(TokioIo::new(stream), service)
        .await;
}

struct ConsumerResponse {
    status: StatusCode,
    headers: HeaderMap,
    body: Vec<u8>,
}
