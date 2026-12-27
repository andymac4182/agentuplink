//! The routes every tenant's own address has.

use std::sync::Arc;

use axum::{
    Extension, Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Path, Request, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post, put},
};
use serde_json::json;
use tower::ServiceExt;
use tunnel_connector::{
    DOOR_KEY_PATH, DeviceRequest, Door, ENROLL_PATH, EnrollRequest, MAX_REQUEST_BYTES,
    MOST_REFUSED, enrollment_bearer,
};
use uuid::Uuid;

use crate::{
    held, pages, refusals, signin,
    tenant::{ClientAddress, Tenant, authorization},
    tunnels::EnrollError,
};

/// How long a device takes from joining until its session serves.
const SETTLE: std::time::Duration = std::time::Duration::from_secs(3);

/// Everything at a tenant's own address.
pub fn router(tenant: &Arc<Tenant>) -> Result<Router, String> {
    let router = Router::new()
        .route(
            &format!("{ENROLL_PATH}/{{device}}"),
            post(enroll)
                .delete(leave)
                .layer(DefaultBodyLimit::max(2 * MAX_REQUEST_BYTES)),
        )
        .route(
            &format!("{ENROLL_PATH}/{{device}}{DOOR_KEY_PATH}"),
            put(door_key).layer(DefaultBodyLimit::max(4096)),
        )
        .route("/", get(front_page))
        .merge(signin::token_routes().layer(axum::middleware::from_fn(signin::for_any_page)))
        .merge(signin::page_routes());
    let noted = axum::middleware::from_fn_with_state(tenant.clone(), refusals::note);
    let router = router.route_layer(noted).with_state(tenant.clone());
    Ok(match &tenant.adapter {
        // What is no route here is the adapter's to answer.
        Some(adapter) => {
            let theirs: Router = adapter.router(tenant)?;
            router.fallback(move |request: Request| {
                let theirs = theirs.clone();
                async move {
                    theirs
                        .oneshot(request)
                        .await
                        .unwrap_or_else(|never| match never {})
                }
            })
        }
        None => router
            .fallback(|| async { (StatusCode::NOT_FOUND, Json(json!({ "error": "not_found" }))) }),
    })
}

async fn front_page(State(tenant): State<Arc<Tenant>>) -> Response {
    let welcome = tenant.adapter.as_ref().map_or_else(
        || {
            format!(
                "This is an Agent Uplink server. To give a service on your machine an address, run: tunnel-exit-node join {} --name NAME --to 127.0.0.1:PORT",
                tenant.origin
            )
        },
        |adapter| adapter.welcome(),
    );
    pages::message(StatusCode::OK, &tenant.settings.name, &welcome)
}

/// Whether a request has the secret of this device's token.
fn has_secret(tenant: &Tenant, device: Uuid, headers: &HeaderMap) -> bool {
    let expected = enrollment_bearer(&tenant.keys.connector_secret(device));
    let presented = authorization(headers, "bearer").unwrap_or_default();
    aws_lc_rs::constant_time::verify_slices_are_equal(presented.as_bytes(), expected.as_bytes())
        .is_ok()
}

/// A device says what it makes its apps' tickets with.
async fn door_key(
    State(tenant): State<Arc<Tenant>>,
    Path(device): Path<Uuid>,
    headers: HeaderMap,
    body: Bytes,
) -> StatusCode {
    if !has_secret(&tenant, device, &headers) {
        return StatusCode::UNAUTHORIZED;
    }
    let Ok(door) = serde_json::from_slice::<Door>(&body) else {
        return StatusCode::BAD_REQUEST;
    };
    if door.refused.len() > MOST_REFUSED {
        return StatusCode::BAD_REQUEST;
    }
    match tenant.address_of(device).await {
        Ok(Some(_)) => {}
        Ok(None) => return StatusCode::GONE,
        Err(_) => return StatusCode::SERVICE_UNAVAILABLE,
    }
    match tenant.store.set_door(device, &door).await {
        Ok(()) => StatusCode::NO_CONTENT,
        Err(error) => {
            tracing::warn!("public: tickets of {device}: {error}");
            StatusCode::SERVICE_UNAVAILABLE
        }
    }
}

/// A device gives up its address, for good.
async fn leave(
    State(tenant): State<Arc<Tenant>>,
    Path(device): Path<Uuid>,
    headers: HeaderMap,
) -> StatusCode {
    if !has_secret(&tenant, device, &headers) {
        return StatusCode::UNAUTHORIZED;
    }
    match tenant.end(device).await {
        Ok(()) => StatusCode::NO_CONTENT,
        Err(error) => {
            tracing::warn!("public: leave {device}: {error}");
            StatusCode::SERVICE_UNAVAILABLE
        }
    }
}

/// A device exchanges the secret in its token for what it needs to open its
/// session.  401, 409 and 410 tell it that only a new token helps.
async fn enroll(
    State(tenant): State<Arc<Tenant>>,
    Extension(ClientAddress(client)): Extension<ClientAddress>,
    Path(device): Path<Uuid>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !has_secret(&tenant, device, &headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let request = serde_json::from_slice::<EnrollRequest>(&body)
        .ok()
        .and_then(|request| {
            let verified = DeviceRequest::verify(device, &request.csr).ok()?;
            Some((verified, request.http_proxy, request.connect))
        });
    let Some((request, http_proxy, connect)) = request else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let failed = |error: &dyn std::fmt::Display| {
        tracing::warn!("public: join {device}: {error}");
        StatusCode::SERVICE_UNAVAILABLE.into_response()
    };
    let address = match tenant.address_of(device).await {
        Ok(Some(address)) => address,
        Ok(None) => return StatusCode::GONE.into_response(),
        Err(error) => return failed(&error),
    };
    let place = (
        tenant.public_host(&address.name),
        tenant.service.config.control_url(),
    );
    let enrolled = tenant.tunnels.enroll(
        &tenant.service.state,
        &tenant.keys,
        &address,
        (&request, http_proxy, connect),
        place,
    );
    let configuration = match enrolled.await {
        Ok(configuration) => configuration,
        Err(EnrollError::KeyReplaced) => return StatusCode::CONFLICT.into_response(),
        Err(EnrollError::Failed(error)) => return failed(&error),
    };
    // Whoever ended the address in the meantime found no device to revoke.
    match tenant.address_of(device).await {
        Ok(Some(_)) => {}
        Ok(None) => {
            if let Err(error) = tenant.end(device).await {
                return failed(&error);
            }
            return StatusCode::GONE.into_response();
        }
        Err(error) => return failed(&error),
    }
    tenant.service.shares.enrolled(client);
    tokio::spawn(async move {
        tokio::time::sleep(SETTLE).await;
        if let Err(error) = held::wake(&tenant, &address.name).await {
            tracing::warn!("public: held webhooks: {error}");
        }
    });
    Json(configuration).into_response()
}
