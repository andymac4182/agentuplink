//! Fixed-target HTTP routes for an embedded relay.

use std::sync::Arc;

use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{any, get},
};
use tunnel_catalog::OidcVerifier;
use uuid::Uuid;

use super::{HttpState, Request};

/// One opt-in HTTP mount that always addresses the configured device and
/// service. Requests may choose an origin-form path and query, but cannot
/// select another destination.
#[derive(Clone)]
pub struct EmbeddedHttpMount {
    pub(crate) path: String,
    pub(crate) device_id: Uuid,
    pub(crate) service_id: Uuid,
    pub(crate) oidc: Arc<OidcVerifier>,
}

impl EmbeddedHttpMount {
    /// Configure a literal path prefix, fixed device and service, and the
    /// verifier used for requests at this mount.
    ///
    /// # Errors
    /// The path is not a valid literal path prefix, or an identifier is nil.
    pub fn new(
        path: impl Into<String>,
        device_id: Uuid,
        service_id: Uuid,
        oidc: Arc<OidcVerifier>,
    ) -> Result<Self, &'static str> {
        let path = path.into();
        if !crate::embedded_rules::embedded_path_prefix_is_valid(&path) {
            return Err("embedded HTTP mount paths must be valid literal path prefixes");
        }
        if device_id.is_nil() || service_id.is_nil() {
            return Err("embedded HTTP mount identifiers must not be nil");
        }
        Ok(Self {
            path,
            device_id,
            service_id,
            oidc,
        })
    }

    /// The literal path prefix this mount handles.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }
}

/// Check reserved paths and segment-aware overlap for the complete set.
pub(crate) fn validate_mounts(mounts: &[EmbeddedHttpMount]) -> Result<(), &'static str> {
    if mounts.is_empty() {
        return Err("embedded HTTP mounts must not be empty");
    }
    const RESERVED: &[&str] = &[
        "/.well-known",
        "/v1/devices",
        "/v1/tunnel",
        "/readyz",
        "/livez",
        "/version",
        "/metrics",
    ];
    for (index, mount) in mounts.iter().enumerate() {
        if RESERVED
            .iter()
            .any(|reserved| paths_overlap(&mount.path, reserved))
        {
            return Err("embedded HTTP mount path overlaps a reserved relay route");
        }
        if mounts[..index]
            .iter()
            .any(|earlier| paths_overlap(&mount.path, &earlier.path))
        {
            return Err("embedded HTTP mount paths must not overlap");
        }
    }
    Ok(())
}

fn paths_overlap(left: &str, right: &str) -> bool {
    left == right
        || left
            .strip_prefix(right)
            .is_some_and(|rest| rest.starts_with('/'))
        || right
            .strip_prefix(left)
            .is_some_and(|rest| rest.starts_with('/'))
}

#[derive(Clone)]
struct MountState {
    relay: HttpState,
    device_id: Uuid,
    service_id: Uuid,
    mount_path: String,
    metadata_path: String,
}

/// Add the validated mount routes to the consumer router. Each mount receives
/// a cloned relay state with its own OIDC verifier and resource path prefix.
pub(crate) fn add_routes(
    mut router: Router<HttpState>,
    state: &HttpState,
    mounts: &[EmbeddedHttpMount],
) -> Router<HttpState> {
    for mount in mounts {
        let mut fields = (**state).clone();
        fields.oidc = Some(Arc::clone(&mount.oidc));
        if let Some(exports) = fields.http_forward.as_ref() {
            let resource_prefix = format!("{}{}", exports.mount_prefix(), mount.path);
            fields.http_forward = Some(Arc::new(
                exports.as_ref().clone().with_mount_prefix(&resource_prefix),
            ));
        }
        let metadata_path = format!(
            "{}{}",
            crate::http::forward::authorization::PROTECTED_RESOURCE_WELL_KNOWN,
            mount.path
        );
        let route_state = MountState {
            relay: HttpState::from(fields),
            device_id: mount.device_id,
            service_id: mount.service_id,
            mount_path: mount.path.clone(),
            metadata_path: metadata_path.clone(),
        };
        router = router
            .route(
                mount.path(),
                any(embedded_http_route).with_state(route_state.clone()),
            )
            .route(
                &format!("{}/{{*rest}}", mount.path),
                any(embedded_http_route).with_state(route_state.clone()),
            )
            .route(
                &metadata_path,
                get(protected_resource_metadata).with_state(route_state.clone()),
            )
            .route(
                &format!("{metadata_path}/"),
                get(protected_resource_metadata).with_state(route_state.clone()),
            )
            .route(
                &format!("{}/{{*rest}}", metadata_path),
                get(protected_resource_metadata).with_state(route_state),
            );
    }
    router
}

async fn embedded_http_route(State(state): State<MountState>, mut request: Request) -> Response {
    if request.method() == http::Method::CONNECT || requests_upgrade(request.headers()) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    if has_duplicate_authorization(request.headers())
        || has_workload_credentials(request.headers())
        || (request.version() != http::Version::HTTP_2
            && (request.uri().scheme().is_some() || request.uri().authority().is_some()))
    {
        return StatusCode::BAD_REQUEST.into_response();
    }
    if has_target_override(request.headers()) {
        return StatusCode::BAD_REQUEST.into_response();
    }

    let Some(path_and_query) = request.uri().path_and_query().map(|value| value.as_str()) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Some(suffix) = path_and_query.strip_prefix(&state.mount_path) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let suffix = if suffix.is_empty() {
        "/".to_owned()
    } else if suffix.starts_with('?') {
        format!("/{suffix}")
    } else if suffix.starts_with('/') {
        suffix.to_owned()
    } else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Ok(uri) = suffix.parse::<http::Uri>() else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    *request.uri_mut() = uri;

    // This mount is intentionally a closed ingress boundary. Only the
    // ordinary request fields understood by the default proxy profile and a
    // single relay bearer survive. Cookies, credentials, identity fields and
    // caller-defined headers do not enter the tunnel.
    retain_forwardable_headers(request.headers_mut());
    let Some(device) = HeaderValue::from_str(&state.device_id.to_string()).ok() else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let Some(service) = HeaderValue::from_str(&state.service_id.to_string()).ok() else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    request
        .headers_mut()
        .insert(tunnel_http_forward::proxy::EXIT_NODE_ID, device);
    request
        .headers_mut()
        .insert(tunnel_http_forward::proxy::SERVICE_ID, service);

    crate::http::forward::http_proxy_route(axum::extract::State(state.relay), request).await
}

fn has_workload_credentials(headers: &HeaderMap) -> bool {
    headers.contains_key(tunnel_http_forward::proxy::WORKLOAD_AUTHORIZATION)
        || headers.contains_key(header::PROXY_AUTHORIZATION)
        || headers.contains_key(header::COOKIE)
        || headers.contains_key("x-api-key")
}

fn has_duplicate_authorization(headers: &HeaderMap) -> bool {
    headers.get_all(header::AUTHORIZATION).iter().count() > 1
}

fn retain_forwardable_headers(headers: &mut HeaderMap) {
    headers.retain(|name, _| {
        name == header::AUTHORIZATION
            || matches!(
                name.as_str(),
                "host"
                    | "content-length"
                    | "transfer-encoding"
                    | "content-encoding"
                    | "trailer"
                    | "connection"
                    | "keep-alive"
                    | "proxy-connection"
                    | "expect"
                    | "accept"
                    | "content-type"
                    | "accept-language"
                    | "if-modified-since"
                    | "if-none-match"
                    | "range"
            )
    });
}

fn has_target_override(headers: &HeaderMap) -> bool {
    [
        tunnel_http_forward::proxy::EXIT_NODE_ID,
        tunnel_http_forward::proxy::EXIT_NODE_GROUP_ID,
        tunnel_http_forward::proxy::SERVICE_ID,
        "x-destination-host",
        "x-destination-scheme",
        "x-client-id",
        "x-client-group-id",
    ]
    .into_iter()
    .any(|name| headers.contains_key(name))
}

fn requests_upgrade(headers: &HeaderMap) -> bool {
    headers.contains_key(header::UPGRADE)
        || headers
            .keys()
            .any(|name| name.as_str().starts_with("sec-websocket-"))
        || headers
            .get_all(header::CONNECTION)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .flat_map(|value| value.split(','))
            .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
}

async fn protected_resource_metadata(
    State(state): State<MountState>,
    request: Request,
) -> Response {
    let (Some(exports), Some(oidc)) =
        (state.relay.http_forward.as_ref(), state.relay.oidc.as_ref())
    else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some(origin) = crate::http::forward::authorization::resource_origin(
        exports,
        request.headers(),
        request.uri(),
    ) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let suffix = request
        .uri()
        .path()
        .strip_prefix(&state.metadata_path)
        .unwrap_or_default();
    let resource = format!("{origin}{}{suffix}", exports.mount_prefix());
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "resource": resource,
            "authorization_servers": [oidc.config().issuer.clone()],
            "scopes_supported": crate::http::forward::authorization::scopes_supported(oidc),
            "bearer_methods_supported": ["header"],
            "resource_name": "Embedded HTTP mount",
        })),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rcgen::KeyPair;
    use tunnel_catalog::{ApprovedJwk, OidcConfig, OidcVerifier};

    use super::*;

    fn verifier() -> Arc<OidcVerifier> {
        let key = KeyPair::generate_for(&rcgen::PKCS_ED25519).expect("test key");
        let approved =
            ApprovedJwk::from_ed25519_der("mount-test", key.public_key_raw()).expect("test JWK");
        Arc::new(
            OidcVerifier::new(
                OidcConfig::new(
                    "https://issuer.test",
                    ["mount-audience".to_owned()],
                    vec![approved],
                )
                .expect("test OIDC config"),
            )
            .expect("test verifier"),
        )
    }

    fn mount(path: &str) -> EmbeddedHttpMount {
        EmbeddedHttpMount::new(path, Uuid::new_v4(), Uuid::new_v4(), verifier())
            .expect("valid mount")
    }

    #[test]
    fn mount_paths_are_literal_disjoint_and_avoid_relay_routes() {
        let mounts = vec![mount("/api/one"), mount("/api/two")];
        assert!(validate_mounts(&mounts).is_ok());
        assert!(validate_mounts(&[mount("/api"), mount("/api/child")]).is_err());
        assert!(validate_mounts(&[mount("/readyz/child")]).is_err());
        assert!(validate_mounts(&[mount("/.well-known/custom")]).is_err());
        assert!(validate_mounts(&[mount("/v1/devices/custom")]).is_err());
        assert!(validate_mounts(&[mount("/v1/tunnel/control")]).is_err());
        assert!(validate_mounts(&[mount("/api"), mount("/apix")]).is_ok());
    }

    #[test]
    fn mount_construction_rejects_ambiguous_paths_and_nil_ids() {
        let verifier = verifier();
        assert!(
            EmbeddedHttpMount::new("/", Uuid::new_v4(), Uuid::new_v4(), verifier.clone()).is_err()
        );
        assert!(
            EmbeddedHttpMount::new(
                "/api/../other",
                Uuid::new_v4(),
                Uuid::new_v4(),
                verifier.clone()
            )
            .is_err()
        );
        assert!(EmbeddedHttpMount::new("/api", Uuid::nil(), Uuid::new_v4(), verifier).is_err());
    }

    #[test]
    fn mount_ingress_keeps_only_standard_fields_and_one_relay_bearer() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            "Bearer token".parse().expect("header"),
        );
        headers.insert("accept", "application/json".parse().expect("header"));
        headers.insert("host", "relay.test".parse().expect("header"));
        headers.insert("cookie", "session=secret".parse().expect("header"));
        headers.insert("x-forwarded-for", "127.0.0.1".parse().expect("header"));
        headers.insert(
            "x-authorization",
            "Bearer workload".parse().expect("header"),
        );
        headers.insert("x-custom", "private".parse().expect("header"));
        assert!(has_workload_credentials(&headers));
        retain_forwardable_headers(&mut headers);
        assert!(!has_workload_credentials(&headers));
        assert!(headers.contains_key(header::AUTHORIZATION));
        assert!(headers.contains_key("accept"));
        assert!(headers.contains_key("host"));
        assert!(!headers.contains_key("cookie"));
        assert!(!headers.contains_key("x-forwarded-for"));
        assert!(!headers.contains_key("x-authorization"));
        assert!(!headers.contains_key("x-custom"));

        headers.append(
            header::AUTHORIZATION,
            "Bearer second".parse().expect("header"),
        );
        assert!(has_duplicate_authorization(&headers));
    }

    #[test]
    fn mount_ingress_rejects_overrides_and_upgrade_shapes() {
        let mut headers = HeaderMap::new();
        headers.insert(
            tunnel_http_forward::proxy::SERVICE_ID,
            "caller".parse().expect("header"),
        );
        assert!(has_target_override(&headers));
        headers.clear();
        headers.insert(
            header::CONNECTION,
            "keep-alive, Upgrade".parse().expect("header"),
        );
        assert!(requests_upgrade(&headers));
        headers.clear();
        headers.insert("sec-websocket-key", "key".parse().expect("header"));
        assert!(requests_upgrade(&headers));
    }
}
