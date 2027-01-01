//! Fixed-target HTTP routes for an embedded relay.

use std::sync::Arc;

use axum::{
    Extension, Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode, header, request::Parts},
    response::{IntoResponse, Response},
    routing::{any, get},
};
use tunnel_catalog::{CallerAuth, CallerRoute, OidcVerifier};
use uuid::Uuid;

use super::{HttpState, Request, forward::HttpProxyMount};

/// One opt-in HTTP mount that always addresses the configured device or group and
/// service. Requests may choose an origin-form path and query, but cannot
/// select another destination.
#[derive(Clone)]
pub struct EmbeddedHttpMount {
    pub(crate) path: String,
    caller_auth: Arc<CallerAuth>,
    mount: HttpProxyMount,
    exit_node_group_id: Option<Uuid>,
}

impl EmbeddedHttpMount {
    /// Check the same forbidden selectors, credential combinations and
    /// upgrade headers as the mount itself. Use this *before* a host filter
    /// removes headers. The route always repeats this check on dispatch.
    ///
    /// # Errors
    /// Rejects ambiguous authorization and workload or routing overrides.
    pub fn validate_headers(headers: &HeaderMap) -> Result<(), StatusCode> {
        if has_duplicate_authorization(headers)
            || has_workload_credentials(headers)
            || has_target_override(headers)
            || requests_upgrade(headers)
        {
            return Err(StatusCode::BAD_REQUEST);
        }
        Ok(())
    }

    /// Require a single Host field for an HTTPS virtual host (a DNS name
    /// without a port). An explicit default port is permitted. Any separate
    /// request authority must agree exactly, ignoring ASCII case. This
    /// validates routing only. It does not authenticate the proxy or caller.
    ///
    /// # Errors
    /// Missing, duplicate, malformed or misdirected authorities are refused.
    pub fn require_https_host(parts: &Parts, expected: &str) -> Result<(), StatusCode> {
        let mut values = parts.headers.get_all(header::HOST).iter();
        let host = values
            .next()
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        if values.next().is_some()
            || expected.is_empty()
            || !expected
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
            || !host
                .strip_suffix(":443")
                .unwrap_or(host)
                .eq_ignore_ascii_case(expected)
            || parts
                .uri
                .authority()
                .is_some_and(|a| !a.as_str().eq_ignore_ascii_case(host))
            || parts
                .uri
                .scheme()
                .is_some_and(|scheme| scheme != &http::uri::Scheme::HTTPS)
        {
            return Err(StatusCode::MISDIRECTED_REQUEST);
        }
        Ok(())
    }

    /// After verifying the caller into a typed context, consume all headers
    /// except Host, Accept, Content-Type and Content-Length. Opt in only for
    /// hosts whose application protocol uses precisely this restricted set.
    /// This also drops the original Authorization and any trace context.
    ///
    /// # Errors
    /// Rejects repeated fields in the retained set and forbidden input. On
    /// failure the original headers are unchanged.
    pub fn retain_authenticated_content_headers(headers: &mut HeaderMap) -> Result<(), StatusCode> {
        Self::validate_headers(headers)?;
        const KEEP: [header::HeaderName; 4] = [
            header::HOST,
            header::ACCEPT,
            header::CONTENT_TYPE,
            header::CONTENT_LENGTH,
        ];
        if KEEP
            .iter()
            .any(|key| headers.get_all(key).iter().nth(1).is_some())
        {
            return Err(StatusCode::BAD_REQUEST);
        }
        headers.retain(|name, _| KEEP.contains(name));
        Ok(())
    }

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
        let caller_auth =
            Arc::new(CallerAuth::oidc(oidc).map_err(|_| "invalid mount caller policy")?);
        Self::new_with_caller_auth(path, device_id, service_id, caller_auth)
    }

    /// Mount a fixed service with a host-supplied caller policy. The same
    /// route validation, admission limits and catalog grants apply as in
    /// [`Self::new`]. Configure the owner to accept the forwarded principal
    /// when serving this mount across a peer cluster.
    ///
    /// # Errors
    /// Refuses invalid literal paths and nil destination identifiers.
    pub fn new_with_caller_auth(
        path: impl Into<String>,
        device_id: Uuid,
        service_id: Uuid,
        caller_auth: Arc<CallerAuth>,
    ) -> Result<Self, &'static str> {
        let path = path.into();
        if !crate::embedded_rules::embedded_path_prefix_is_valid(&path) {
            return Err("embedded HTTP mount paths must be valid literal path prefixes");
        }
        if device_id.is_nil() || service_id.is_nil() {
            return Err("embedded HTTP mount identifiers must not be nil");
        }
        let mount =
            HttpProxyMount::from_embedded(&path, device_id, service_id, Arc::clone(&caller_auth));
        Ok(Self {
            path,
            caller_auth,
            mount,
            exit_node_group_id: None,
        })
    }

    /// Mount a fixed service selected from one configured exit-node group,
    /// using a host-supplied caller policy. Requests cannot choose a group or
    /// service, and group admission and revalidation use the same path as the
    /// public HTTP proxy route.
    ///
    /// # Errors
    /// Refuses invalid literal paths and nil group or service identifiers.
    pub fn new_group_with_caller_auth(
        path: impl Into<String>,
        exit_node_group_id: Uuid,
        service_id: Uuid,
        caller_auth: Arc<CallerAuth>,
    ) -> Result<Self, &'static str> {
        let path = path.into();
        if !crate::embedded_rules::embedded_path_prefix_is_valid(&path) {
            return Err("embedded HTTP mount paths must be valid literal path prefixes");
        }
        if exit_node_group_id.is_nil() || service_id.is_nil() {
            return Err("embedded HTTP mount identifiers must not be nil");
        }
        let mount = HttpProxyMount::from_embedded(
            &path,
            exit_node_group_id,
            service_id,
            Arc::clone(&caller_auth),
        );
        Ok(Self {
            path,
            caller_auth,
            mount,
            exit_node_group_id: Some(exit_node_group_id),
        })
    }

    /// Give an authenticated group call time to discover a trusted owner
    /// during a handoff. Off by default. Only the initial read-only selection
    /// may wait, before OPEN or any request body bytes. This never retries a
    /// dispatch. A cluster uses its bounded pool of peer-route waiting places.
    /// With rolling updates, the same interval includes waiting for the
    /// first authenticated probes of peers joining a serving relay. This
    /// never extends the retry window after an OPEN or an ordinary outage.
    /// The relay's operation deadline may shorten this interval. The caller,
    /// grant and route are checked again after waiting.
    ///
    /// # Errors
    /// Requires a group mount and a positive duration of at most 30 seconds.
    /// Without a cluster or a free waiting place the original refusal stands.
    pub fn with_owner_discovery_wait(
        mut self,
        limit: std::time::Duration,
    ) -> Result<Self, &'static str> {
        if self.exit_node_group_id.is_none()
            || limit.is_zero()
            || limit
                > std::time::Duration::from_secs(tunnel_cluster_runtime::config::MAX_LEAVE_SECONDS)
        {
            return Err("owner discovery requires a group and a wait in (0, 30s]");
        }
        self.mount.owner_discovery = limit;
        Ok(self)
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
    if mounts.len() > super::forward::MAX_HTTP_PROXY_MOUNTS {
        return Err("an HTTP export set may contain at most 64 fixed mounts");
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
    mount: HttpProxyMount,
    caller_auth: Arc<CallerAuth>,
    exit_node_group_id: Option<Uuid>,
    metadata_path: String,
}

/// Add the validated mount routes to the consumer router. Each mount receives
/// a cloned relay state with its own caller policy and resource path prefix.
pub(crate) fn add_routes(
    mut router: Router<HttpState>,
    state: &HttpState,
    mounts: &[EmbeddedHttpMount],
) -> Router<HttpState> {
    for mount in mounts {
        let mut fields = (**state).clone();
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
            mount: mount.mount.clone(),
            caller_auth: Arc::clone(&mount.caller_auth),
            exit_node_group_id: mount.exit_node_group_id,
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
    if request.method() == http::Method::CONNECT
        || EmbeddedHttpMount::validate_headers(request.headers()).is_err()
        || (request.version() != http::Version::HTTP_2
            && (request.uri().scheme().is_some() || request.uri().authority().is_some()))
    {
        return StatusCode::BAD_REQUEST.into_response();
    }

    // Preserve the original request head for verification. The shared
    // fixed-mount route applies the configured device or group selector and
    // strips the origin path.
    retain_forwardable_headers(request.headers_mut());
    match state.exit_node_group_id {
        Some(group_id) => {
            super::forward::http_proxy_group_mount_route(
                State(state.relay),
                Extension(state.mount),
                group_id,
                request,
            )
            .await
        }
        None => {
            super::forward::http_proxy_mount_route(
                State(state.relay),
                Extension(state.mount),
                request,
            )
            .await
        }
    }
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
        "x-destination-port",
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
        || headers.get_all(header::CONNECTION).iter().any(|value| {
            value.to_str().map_or(true, |tokens| {
                tokens
                    .split(',')
                    .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
            })
        })
}

async fn protected_resource_metadata(
    State(state): State<MountState>,
    request: Request,
) -> Response {
    let Some(exports) = state.relay.http_forward.as_ref() else {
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
    let caller_route = if state.exit_node_group_id.is_some() {
        CallerRoute::ExitGroup
    } else {
        CallerRoute::HttpForward
    };
    let authorization_servers: Vec<_> = state
        .caller_auth
        .metadata_for(caller_route)
        .map(|metadata| metadata.authorization_server)
        .into_iter()
        .collect();
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "resource": resource,
            "authorization_servers": authorization_servers,
            "scopes_supported": super::forward::authorization::scopes_supported_for_caller_auth(
                &state.caller_auth, caller_route
            ),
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
    fn group_mount_fixes_group_and_service_and_rejects_nil_ids() {
        let group_id = Uuid::new_v4();
        let service_id = Uuid::new_v4();
        let mount = EmbeddedHttpMount::new_group_with_caller_auth(
            "/api/group",
            group_id,
            service_id,
            Arc::new(CallerAuth::oidc(verifier()).expect("caller auth")),
        )
        .expect("valid group mount");

        use std::time::Duration;
        assert_eq!(mount.path(), "/api/group");
        assert!(mount.mount.owner_discovery.is_zero());
        assert!(
            mount
                .clone()
                .with_owner_discovery_wait(Duration::ZERO)
                .is_err()
        );
        assert!(
            mount
                .clone()
                .with_owner_discovery_wait(Duration::from_secs(31))
                .is_err()
        );
        let direct = EmbeddedHttpMount::new_with_caller_auth(
            "/other",
            group_id,
            service_id,
            Arc::clone(&mount.caller_auth),
        )
        .unwrap();
        assert!(
            direct
                .with_owner_discovery_wait(Duration::from_secs(1))
                .is_err()
        );
        let mount = mount
            .with_owner_discovery_wait(Duration::from_secs(30))
            .unwrap();
        assert_eq!(mount.mount.owner_discovery, Duration::from_secs(30));
        assert_eq!(mount.exit_node_group_id, Some(group_id));
        assert_eq!(mount.mount.service_id(), service_id);
        assert!(
            EmbeddedHttpMount::new_group_with_caller_auth(
                "/api/group",
                Uuid::nil(),
                service_id,
                Arc::new(CallerAuth::oidc(verifier()).expect("caller auth")),
            )
            .is_err()
        );
        assert!(
            EmbeddedHttpMount::new_group_with_caller_auth(
                "/api/group",
                group_id,
                Uuid::nil(),
                Arc::new(CallerAuth::oidc(verifier()).expect("caller auth")),
            )
            .is_err()
        );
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
    fn strict_host_checks_single_authority_and_default_tls_port() {
        let (mut parts, ()) = http::Request::builder()
            .uri("https://relay.test:443/path")
            .header("host", "RELAY.TEST:443")
            .body(())
            .unwrap()
            .into_parts();
        EmbeddedHttpMount::require_https_host(&parts, "relay.test").unwrap();
        for uri in ["https://other.test/path", "http://relay.test:443/path"] {
            parts.uri = uri.parse().unwrap();
            assert!(EmbeddedHttpMount::require_https_host(&parts, "relay.test").is_err());
        }
        parts.uri = "/path".parse().unwrap();
        parts.headers.append("host", "relay.test".parse().unwrap());
        assert!(EmbeddedHttpMount::require_https_host(&parts, "relay.test").is_err());
    }

    #[test]
    fn authenticated_content_filter_refuses_ambiguity_before_discarding_credentials() {
        let mut headers = HeaderMap::new();
        for (name, value) in [
            ("host", "relay.test"),
            ("authorization", "Bearer probe"),
            ("traceparent", "untrusted"),
            ("x-custom", "private"),
            ("accept", "text/plain"),
            ("content-type", "text/plain"),
            ("content-length", "3"),
        ] {
            headers.insert(name, value.parse().unwrap());
        }
        for name in [
            "accept",
            "authorization",
            "content-length",
            "x-destination-port",
            "upgrade",
            "cookie",
        ] {
            let mut copy = headers.clone();
            copy.append(name, "1".parse().unwrap());
            assert!(EmbeddedHttpMount::retain_authenticated_content_headers(&mut copy).is_err());
            assert!(copy.contains_key("x-custom"));
        }
        let mut invalid = headers.clone();
        invalid.insert(
            header::CONNECTION,
            http::HeaderValue::from_bytes(&[0xff]).unwrap(),
        );
        assert!(EmbeddedHttpMount::validate_headers(&invalid).is_err());
        EmbeddedHttpMount::retain_authenticated_content_headers(&mut headers).unwrap();
        assert_eq!(headers.len(), 4);
        for name in ["host", "content-type", "content-length", "accept"] {
            assert!(headers.contains_key(name));
        }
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
