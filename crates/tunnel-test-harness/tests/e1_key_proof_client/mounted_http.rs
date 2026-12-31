use super::*;
use axum::{
    Router,
    body::{Bytes, to_bytes},
    extract::State,
    http::{HeaderMap, Method, header},
};
use chrono::{Duration as ChronoDuration, Utc};
use tunnel_catalog::{
    CallerAuth, CallerAuthLimits, CallerAuthPolicy, CallerCredentialRules, CallerIdentityProvider,
    CallerKind, CallerPrincipal, CallerRoute, CallerVerificationError, CallerVerificationFuture,
    CallerVerificationRequest, CredentialRequirement, DelegationPolicy, GrantSpec, PermissionSet,
    ServiceSpec, VerifiedCallerContext as VerifiedCaller,
};
use tunnel_exit_node::HttpProxyConfig;
use tunnel_relay::{HTTP_FORWARD_OPERATION, HttpForwardServeConfig, HttpProxyMount};
use uuid::Uuid;

const MOUNT: &str = "/internal/services/";
const ACTOR_ISSUER: &str = "https://service-issuer.e1.test";
const USER_ISSUER: &str = "https://issuer.e1.test/";
const BEARER: &str = "Bearer synthetic-mount-service";
const CONTEXT: &str = "synthetic-mounted-user";
const GET_TARGET: &str = "records/current?view=compact%2Ffull&limit=3";
const POST_TARGET: &str = "records/binary";
const PAYLOAD: &[u8] = b"\x00\x01mounted\xff\x80\x00";

struct MountVerifier(String);

impl CallerIdentityProvider for MountVerifier {
    fn verify<'a>(
        &'a self,
        request: CallerVerificationRequest<'a>,
    ) -> CallerVerificationFuture<'a> {
        Box::pin(async move {
            const GET_PATH: &str = "/tunnel/internal/services/records/current";
            const POST_PATH: &str = "/tunnel/internal/services/records/binary";
            if request.credentials.authorization != Some(BEARER)
                || request.credentials.user_context != Some(CONTEXT)
                || request.context.route != CallerRoute::HttpForward
                || request.context.operation != HTTP_FORWARD_OPERATION
                || !matches!(request.context.original_path, Some(GET_PATH | POST_PATH))
                || request.context.is_upgrade
            {
                return Err(CallerVerificationError::Rejected);
            }
            let actor = CallerPrincipal::new(CallerKind::Service, ACTOR_ISSUER, "mount-caller")
                .map_err(|_| CallerVerificationError::Rejected)?;
            let user = CallerPrincipal::new(CallerKind::User, USER_ISSUER, &self.0)
                .map_err(|_| CallerVerificationError::Rejected)?;
            VerifiedCaller::new(
                actor,
                Some(user),
                [HTTP_FORWARD_OPERATION.to_owned()].into(),
                Utc::now() + ChronoDuration::minutes(1),
            )
            .map_err(|_| CallerVerificationError::Rejected)
        })
    }
}

#[derive(Clone)]
struct Origin {
    hits: Arc<AtomicUsize>,
    requests: mpsc::Sender<OriginRequest>,
    nonce: String,
}

struct OriginRequest {
    method: Method,
    target: String,
    headers: HeaderMap,
    body: Bytes,
}

async fn record_origin(
    State(origin): State<Origin>,
    request: Request<Body>,
) -> (StatusCode, String) {
    origin.hits.fetch_add(1, Ordering::SeqCst);
    let (parts, body) = request.into_parts();
    let body = to_bytes(body, 1024)
        .await
        .expect("bounded origin request body");
    let status = if parts.method == Method::POST {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    origin
        .requests
        .try_send(OriginRequest {
            method: parts.method,
            target: parts.uri.to_string(),
            headers: parts.headers,
            body,
        })
        .expect("at most two admitted origin requests");
    (status, origin.nonce)
}

async fn send_mounted(
    deployment: &Deployment,
    method: Method,
    suffix: &str,
    headers: &[(&str, &str)],
    payload: &'static [u8],
) -> (StatusCode, Bytes) {
    let mut request = Request::builder()
        .method(method)
        .uri(format!("{PREFIX}{MOUNT}{suffix}"));
    if !payload.is_empty() {
        request = request
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .header(header::CONTENT_LENGTH, payload.len().to_string());
    }
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let response = timeout(
        BUDGET,
        deployment
            .ingress
            .router()
            .oneshot(request.body(Body::from(payload)).expect("mounted request")),
    )
    .await
    .expect("mounted request completed")
    .expect("infallible mounted router");
    let status = response.status();
    let body = to_bytes(response.into_body(), 64 * 1024)
        .await
        .expect("bounded response");
    (status, body)
}

#[tokio::test]
async fn fixed_mount_round_trips_to_the_origin_and_keeps_denials_out() {
    let service_id = Uuid::new_v4();
    let deployment = deploy_with_listener(
        &["localhost"],
        None,
        None,
        |_| {},
        None,
        |topology, fixture| {
            let device_id = topology.devices_a[0].id;
            let tenant_id = topology.tenant_a.id;
            let user = &topology.consumers_a[0];
            fixture.services.push(ServiceSpec {
                tenant_id,
                device_id,
                service_id,
                service_type: tunnel_relay::HTTP_FORWARD_SERVICE_TYPE.to_owned(),
                display_name: "Mounted HTTP origin".to_owned(),
                capabilities: serde_json::json!({
                    "http_forward_profile": "http-proxy-v1",
                    "operations": [HTTP_FORWARD_OPERATION],
                }),
                version: 1,
                active: true,
            });
            fixture.grants.push(GrantSpec {
                tenant_id,
                principal_id: user.id,
                device_id,
                service_id,
                permissions: PermissionSet {
                    operations: [HTTP_FORWARD_OPERATION.to_owned()].into(),
                },
                constraints: serde_json::json!({}),
                expires_at: None,
                active: true,
            });

            let policy = CallerAuthPolicy::provider(Arc::new(MountVerifier(user.name.clone())))
                .with_credentials(CallerCredentialRules {
                    authorization: CredentialRequirement::Required,
                    user_context: CredentialRequirement::Required,
                })
                .with_actor_kinds([CallerKind::Service].into())
                .with_actor_issuer_namespaces([ACTOR_ISSUER.to_owned()])
                .with_principal_issuer_namespaces([USER_ISSUER.to_owned()])
                .with_required_permissions([HTTP_FORWARD_OPERATION.to_owned()])
                .with_delegation(DelegationPolicy::Required);
            let caller_auth = CallerAuth::deny_by_default(CallerAuthLimits::default())
                .unwrap()
                .with_route_policy(CallerRoute::HttpForward, policy)
                .unwrap();
            let mount = HttpProxyMount::new(MOUNT, device_id, service_id)
                .unwrap()
                .with_caller_auth(Arc::new(caller_auth));
            let exports = HttpForwardServeConfig {
                profiles: vec!["http-proxy-v1".to_owned()],
                request_body_bytes: None,
                response_body_bytes: None,
                deadline_seconds: None,
                public_url: None,
                mounts: Vec::new(),
            }
            .exports()
            .unwrap()
            .with_proxy_mount(mount)
            .unwrap();
            ListenerSocketOptions {
                http_forward: Some(exports),
                ..Default::default()
            }
        },
    )
    .await;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = listener.local_addr().unwrap();
    let (requests, mut received) = mpsc::channel(2);
    let hits = Arc::new(AtomicUsize::new(0));
    let origin = Origin {
        hits: Arc::clone(&hits),
        requests,
        nonce: Uuid::new_v4().to_string(),
    };
    let nonce = origin.nonce.clone();
    let origin_task = tokio::spawn(async move {
        axum::serve(
            listener,
            Router::new().fallback(record_origin).with_state(origin),
        )
        .await
        .expect("loopback origin");
    });
    let mut client = deployment.client(key_proof());
    client.exports.insert(
        service_id.to_string(),
        LocalExport {
            kind: LocalExportKind::HttpForward,
            device_canary: None,
            mcp: None,
            acp: None,
            cua: None,
            fs: None,
            proxy: Some(HttpProxyConfig {
                upstream: format!("http://{origin_addr}"),
                ..Default::default()
            }),
        },
    );
    let mut exit = timeout(
        BUDGET,
        tunnel_exit_node::connect(ConnectOptions::new(client)),
    )
    .await
    .expect("exit connected in time")
    .expect("exit connected");
    timeout(BUDGET, exit.wait_ready()).await.unwrap().unwrap();

    let auth = [("authorization", BEARER), ("user-context", CONTEXT)];
    let with_assertions = [
        auth[0],
        auth[1],
        ("cookie", "synthetic=secret"),
        ("client-cert", "synthetic-viewer"),
        ("x-forwarded-for", "192.0.2.1"),
    ];
    for (method, target, payload, status) in [
        (Method::GET, GET_TARGET, &b""[..], StatusCode::OK),
        (Method::POST, POST_TARGET, PAYLOAD, StatusCode::CREATED),
    ] {
        let (got_status, body) = send_mounted(
            &deployment,
            method.clone(),
            target,
            &with_assertions,
            payload,
        )
        .await;
        assert_eq!(got_status, status, "{}", String::from_utf8_lossy(&body));
        assert_eq!(body.as_ref(), nonce.as_bytes());
        let request = timeout(BUDGET, received.recv()).await.unwrap().unwrap();
        assert_eq!(request.method, method);
        assert_eq!(request.target, format!("/{target}"));
        assert_eq!(request.body.as_ref(), payload);
        for name in [
            "authorization",
            "user-context",
            "cookie",
            "client-cert",
            "x-forwarded-for",
        ] {
            assert!(!request.headers.contains_key(name), "{name} reached origin");
        }
    }
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    let unmounted = deployment
        .ingress
        .router()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "{PREFIX}/v1/devices/{}/services/{service_id}/http/{GET_TARGET}",
                    deployment.device().id
                ))
                .header("authorization", BEARER)
                .header("user-context", CONTEXT)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unmounted.status(), StatusCode::NOT_FOUND);

    for headers in [
        [("authorization", "Bearer denied-service"), auth[1]],
        [auth[0], ("user-context", "invalid-user-context")],
    ] {
        let (status, _) = send_mounted(&deployment, Method::GET, GET_TARGET, &headers, b"").await;
        assert!(
            matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN),
            "{status}"
        );
    }
    for header in [
        "x-authorization",
        "x-exit-node-id",
        "x-service-id",
        "x-destination-host",
    ] {
        let (status, _) = send_mounted(
            &deployment,
            Method::GET,
            GET_TARGET,
            &[auth[0], auth[1], (header, "synthetic-override")],
            b"",
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{header}");
    }
    let user = &deployment.topology.consumers_a[0];
    deployment
        .catalog
        .revoke_grant(
            user.tenant_id,
            user.id,
            deployment.device().id,
            service_id,
            Utc::now(),
        )
        .await
        .expect("revoke mounted grant");
    let (status, _) = send_mounted(&deployment, Method::GET, GET_TARGET, &auth, b"").await;
    assert!(
        matches!(status, StatusCode::FORBIDDEN | StatusCode::NOT_FOUND),
        "{status}"
    );

    let (status, body) = deployment
        .echo(b"mounted relay still has both device sockets")
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        expected_echo(b"mounted relay still has both device sockets")
    );

    let ready = deployment
        .ingress
        .router()
        .oneshot(
            Request::builder()
                .uri(format!("{PREFIX}/readyz"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ready.status(), StatusCode::OK);
    exit.shutdown().await.expect("disconnect the exit");
    // Restore the mount grant so the final refusal demonstrates an offline
    // exit, independently of the earlier revoked-grant check.
    deployment
        .catalog
        .upsert_grant(&GrantSpec {
            tenant_id: user.tenant_id,
            principal_id: user.id,
            device_id: deployment.device().id,
            service_id,
            permissions: PermissionSet {
                operations: [HTTP_FORWARD_OPERATION.to_owned()].into(),
            },
            constraints: serde_json::json!({}),
            expires_at: None,
            active: true,
        })
        .await
        .expect("restore mounted grant");
    let (status, _) = send_mounted(&deployment, Method::GET, GET_TARGET, &auth, b"").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        hits.load(Ordering::SeqCst),
        2,
        "refused calls must never hit the origin"
    );
    assert!(received.try_recv().is_err());
    deployment.running.shutdown().await.expect("relay shutdown");
    origin_task.abort();
    assert!(origin_task.await.unwrap_err().is_cancelled());
}
