use super::*;
use protocol::{Actor, User};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
};

const AUDIENCE: &str = "relay.example";
const SERVICE: &str = "workload.example";
const PEOPLE: &str = "people.example";
const STAFF: &str = "staff.example";
const OIDC: &str = "https://login.example/";
const NOW: i64 = 1_800_000_000;
const ECHO: &str = "echo:invoke";

fn make_policy(kind: Kind, route: &str) -> Policy {
    Policy {
        routes: vec![route.into()],
        kind,
        mechanism: if kind == Kind::Staff { "staff" } else { "asap" }.into(),
        issuers: vec![if kind == Kind::Staff { STAFF } else { SERVICE }.into()],
        user_issuer: (kind == Kind::Delegated).then(|| PEOPLE.into()),
        scopes: vec![ECHO.into(), "http:invoke".into()],
    }
}

fn config() -> VerifierConfig {
    VerifierConfig {
        socket: std::env::temp_dir().join(format!("uv-{}", Uuid::new_v4().simple())),
        verifier_uid: rustix::process::geteuid().as_raw(),
        audience: AUDIENCE.into(),
        mode: Mode::Bearer,
        proxy_spki_sha256: vec![],
        max_in_flight: 1,
        timeout_ms: 3000,
        oidc_routes: vec![],
        policy: vec![
            make_policy(Kind::Service, "unary"),
            make_policy(Kind::Delegated, "streaming"),
            make_policy(Kind::Staff, "discovery"),
        ],
    }
}

fn request(p: &Policy) -> Request<'_> {
    Request {
        version: 1,
        request_id: Uuid::new_v4(),
        route: &p.routes[0],
        operation: ECHO,
        is_upgrade: p.routes[0] == "streaming",
        path: None,
        mode: Mode::Bearer,
        kind: p.kind,
        mechanism: &p.mechanism,
        audience: AUDIENCE,
        credential: "synthetic",
        user_context: (p.kind == Kind::Delegated).then_some("context"),
        proxy_spki_sha256: None,
    }
}

fn reply(request: &Request<'_>, now: i64) -> Reply {
    let staff = request.kind == Kind::Staff;
    Reply {
        version: 1,
        request_id: request.request_id,
        accepted: true,
        mode: request.mode,
        mechanism: request.mechanism.into(),
        audience: request.audience.into(),
        actor: Actor {
            issuer: if staff { STAFF } else { SERVICE }.into(),
            subject: if staff { "staff-1" } else { SERVICE }.into(),
            not_before: now - 5,
            expires_at: now + 60,
            scopes: vec![ECHO.into(), "fs:read".into()],
        },
        user: request.user_context.map(|_| User {
            issuer: PEOPLE.into(),
            subject: "user-1".into(),
            not_before: now - 2,
            expires_at: now + 30,
            scopes: vec![ECHO.into(), "http:invoke".into(), "fs:read".into()],
            audience: AUDIENCE.into(),
            delegated_by: SERVICE.into(),
        }),
    }
}

#[test]
fn policies_are_explicit_disjoint_and_bounded() {
    let cfg = config();
    cfg.validate(OIDC, false).unwrap();
    for (issuer, subject, expected) in [
        (SERVICE, SERVICE, "service:asap:workload.example"),
        (PEOPLE, "user-1", "user:asap:people.example"),
        (STAFF, "staff-1", "staff:staff:staff.example"),
    ] {
        assert_eq!(
            cfg.principal_namespace(issuer, subject).unwrap(),
            format!("{NAMESPACE_PREFIX}{expected}")
        );
    }
    for (issuer, subject) in [(SERVICE, "user-1"), ("other", "user-1"), (PEOPLE, " ")] {
        assert!(cfg.principal_namespace(issuer, subject).is_none());
    }
    assert!(!format!("{cfg:?}").contains(SERVICE));
    assert!(cfg.validate(PEOPLE, false).is_err());

    let cases: &[fn(&mut VerifierConfig)] = &[
        |c| c.policy.clear(),
        |c| c.oidc_routes.push("unary".into()),
        |c| c.oidc_routes.push("unknown".into()),
        |c| c.oidc_routes = vec!["files".into(), "files".into()],
        |c| c.policy.push(c.policy[0].clone()),
        |c| c.policy[1].routes[0] = "*".into(),
        |c| c.policy[0].scopes.clear(),
        |c| c.policy[1].scopes = vec!["*".into()],
        |c| c.policy[1].scopes.push(ECHO.into()),
        |c| c.policy[0].issuers.clear(),
        |c| c.policy[1].user_issuer = None,
        |c| c.policy[0].user_issuer = Some(PEOPLE.into()),
        |c| c.policy[1].user_issuer = Some(SERVICE.into()),
        |c| c.policy[2].issuers = vec![PEOPLE.into()],
        |c| c.policy[1].mechanism = "another".into(),
        |c| c.socket = "relative.sock".into(),
        |c| c.socket = format!("/{}", "a".repeat(128)).into(),
        |c| c.verifier_uid = u32::MAX,
        |c| c.timeout_ms = 0,
        |c| c.timeout_ms = 5001,
        |c| c.max_in_flight = 0,
        |c| c.max_in_flight = 257,
        |c| c.proxy_spki_sha256 = vec!["b".repeat(64)],
        |c| c.mode = Mode::Proxy,
    ];
    for (index, change) in cases.iter().enumerate() {
        let mut test = cfg.clone();
        change(&mut test);
        assert!(test.validate(OIDC, true).is_err(), "invalid case {index}");
    }
    let mut proxy = cfg;
    proxy.mode = Mode::Proxy;
    proxy.proxy_spki_sha256.push("b".repeat(64));
    assert!(proxy.validate(OIDC, false).is_err());
    proxy.validate(OIDC, true).unwrap();
    proxy.proxy_spki_sha256.push("b".repeat(64));
    assert!(proxy.validate(OIDC, true).is_err());
}

#[test]
fn actor_and_delegation_must_both_be_current_and_authorized() {
    let policy = make_policy(Kind::Delegated, "streaming");
    let req = request(&policy);
    let now = DateTime::from_timestamp(NOW, 0).unwrap();
    let result = policy.check(&req, reply(&req, NOW), None, now).unwrap();
    assert_eq!(result.actor.issuer, SERVICE);
    assert_eq!(result.user.unwrap().subject, "user-1");
    assert_eq!(result.expires_at.timestamp(), NOW + 30);
    assert_eq!(result.scopes, BTreeSet::from([ECHO.into()]));
    let mut earlier = reply(&req, NOW);
    earlier.actor.expires_at = NOW + 10;
    assert_eq!(
        policy
            .check(&req, earlier, None, now)
            .unwrap()
            .expires_at
            .timestamp(),
        NOW + 10
    );
    let cases: &[fn(&mut Reply)] = &[
        |r| r.version = 2,
        |r| r.request_id = Uuid::new_v4(),
        |r| r.accepted = false,
        |r| r.mode = Mode::Proxy,
        |r| r.mechanism = "oidc".into(),
        |r| r.audience = "other".into(),
        |r| r.actor.issuer = "unauthorized".into(),
        |r| {
            r.actor.issuer = STAFF.into();
            r.actor.subject = "staff-1".into();
        },
        |r| r.actor.subject = "user-1".into(),
        |r| r.actor.not_before = NOW + 1,
        |r| r.actor.not_before = NOW - 3600,
        |r| r.actor.expires_at = NOW,
        |r| r.actor.expires_at = NOW + 3601,
        |r| r.actor.scopes = vec!["fs:read".into()],
        |r| r.actor.scopes = vec!["http:invoke".into()],
        |r| r.user = None,
        |r| r.user.as_mut().unwrap().issuer = "other".into(),
        |r| r.user.as_mut().unwrap().subject = "".into(),
        |r| r.user.as_mut().unwrap().audience = "other".into(),
        |r| r.user.as_mut().unwrap().delegated_by = "another".into(),
        |r| r.user.as_mut().unwrap().not_before = NOW + 1,
        |r| r.user.as_mut().unwrap().expires_at = NOW,
        |r| r.user.as_mut().unwrap().scopes = vec!["http:invoke".into()],
    ];
    for (i, change) in cases.iter().enumerate() {
        let mut response = reply(&req, NOW);
        change(&mut response);
        assert!(
            policy.check(&req, response, None, now).is_err(),
            "invalid case {i}"
        );
    }
    for kind in [Kind::Service, Kind::Staff] {
        let p = make_policy(kind, "unary");
        let single = request(&p);
        let mut response = reply(&single, NOW);
        response.user = reply(&req, NOW).user;
        assert!(p.check(&single, response, None, now).is_err());
    }
    assert!(matches!(
        policy.check(&req, reply(&req, NOW), Some(NOW), now),
        Err(Refusal::Expired)
    ));
    assert_eq!(
        policy
            .check(&req, reply(&req, NOW), Some(NOW + 1), now)
            .unwrap()
            .expires_at
            .timestamp(),
        NOW + 1
    );
}

#[tokio::test]
async fn documented_verifier_exchange_matches_the_stock_delegated_route() {
    let example: serde_json::Value =
        serde_json::from_str(include_str!("../../../../examples/caller-verifier-v1.json")).unwrap();
    let file =
        crate::ServeFile::parse(include_str!("../../../../examples/caller-relay.toml")).unwrap();
    let cfg = file.config.caller_verification.unwrap();
    let policy = cfg
        .policy
        .iter()
        .find(|p| p.routes.iter().any(|route| route == "streaming"))
        .unwrap();
    let mut req = request(policy);
    req.audience = &cfg.audience;
    req.mode = cfg.mode;
    req.request_id = serde_json::from_value(example["request"]["request_id"].clone()).unwrap();
    let now = DateTime::from_timestamp(example["at_unix_seconds"].as_i64().unwrap(), 0).unwrap();
    let local = config();
    let endpoint = Endpoint::bind(&local);
    // The file shows two alternative decisions for the same fixed request.
    for field in ["success", "denial"] {
        let serve = async {
            let (mut socket, bytes) = endpoint.receive().await;
            let frame: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(frame, example["request"]);
            let response = serde_json::to_vec(&example[field]).unwrap();
            socket.write_u32(response.len() as u32).await.unwrap();
            socket.write_all(&response).await.unwrap();
        };
        let (result, ()) = tokio::join!(exchange(&local, &req), serve);
        if field == "denial" {
            assert_eq!(result.err(), Some(Refusal::Rejected));
            continue;
        }
        let verified = policy.check(&req, result.unwrap(), None, now).unwrap();
        assert_eq!(verified.actor.subject, SERVICE);
        assert_eq!(verified.user.unwrap().subject, "user-1");
        assert_eq!(verified.scopes, BTreeSet::from([ECHO.into()]));
        assert_eq!(verified.expires_at.timestamp(), now.timestamp() + 30);
    }
}

#[tokio::test]
async fn only_a_bound_denial_is_a_verifier_rejection() {
    let cfg = config();
    let endpoint = Endpoint::bind(&cfg);
    let verifier = Verifier::new(cfg);
    for bound in [false, true] {
        let serve = async {
            let (mut socket, bytes) = endpoint.receive().await;
            let request: Request<'_> = serde_json::from_slice(&bytes).unwrap();
            let id = if bound {
                request.request_id
            } else {
                Uuid::new_v4()
            };
            let denied =
                serde_json::json!({"version":1, "request_id":id, "accepted":false}).to_string();
            socket.write_u32(denied.len() as u32).await.unwrap();
            socket.write_all(denied.as_bytes()).await.unwrap();
        };
        let (result, ()) = tokio::join!(
            verifier.verify("unary", ECHO, false, None, "opaque", None, None),
            serve
        );
        assert_eq!(
            result.err(),
            Some(if bound {
                Refusal::Rejected
            } else {
                Refusal::InvalidReply
            })
        );
    }
}

// One private server per test, including when the client abandons a call.
struct Endpoint {
    path: PathBuf,
    listener: UnixListener,
}

impl Endpoint {
    fn bind(c: &VerifierConfig) -> Self {
        Self {
            path: c.socket.clone(),
            listener: UnixListener::bind(&c.socket).unwrap(),
        }
    }

    async fn receive(&self) -> (UnixStream, Vec<u8>) {
        let (mut socket, _) = tokio::time::timeout(Duration::from_secs(5), self.listener.accept())
            .await
            .expect("client did not connect")
            .unwrap();
        let len = socket.read_u32().await.unwrap() as usize;
        assert!((1..=protocol::MAX_REQUEST_BYTES).contains(&len));
        let mut bytes = vec![0; len];
        socket.read_exact(&mut bytes).await.unwrap();
        (socket, bytes)
    }
}

impl Drop for Endpoint {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

#[tokio::test]
async fn stock_policy_preserves_the_actor_and_rechecks_the_originating_route_on_a_peer() {
    use tunnel_catalog::{
        CallerCredentials, CallerKind, CallerRequestContext, CallerRoute, TrustedCallerContext,
    };

    let mut file =
        crate::ServeFile::parse(include_str!("../../../../examples/caller-relay.toml")).unwrap();
    let cfg = config();
    let endpoint = Endpoint::bind(&cfg);
    file.config.caller_verification = Some(cfg);
    let auth = caller_auth(&file.config).await.unwrap();
    let context = CallerRequestContext {
        route: CallerRoute::Streaming,
        operation: ECHO,
        is_upgrade: true,
        original_path: Some("/internal/services/users"),
        transport_identity: None,
    };
    let credentials = CallerCredentials {
        authorization: Some("Bearer redeemed-once"),
        user_context: Some("context"),
    };
    assert!(auth.policy_for(context.route).single_use_credentials());
    let now = Utc::now().timestamp();
    let serve = async {
        let (mut socket, bytes) = endpoint.receive().await;
        let request: Request<'_> = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(request.route, "streaming");
        assert_eq!(request.path, Some("/internal/services/users"));
        assert!(request.is_upgrade);
        assert_eq!(request.credential, "redeemed-once");
        let answer = serde_json::to_vec(&reply(&request, now)).unwrap();
        socket.write_u32(answer.len() as u32).await.unwrap();
        socket.write_all(&answer).await.unwrap();
    };
    let (verified, ()) = tokio::join!(auth.verify(credentials, context, None), serve);
    let caller = verified.unwrap();
    assert_eq!(caller.actor.kind, CallerKind::Service);
    assert_eq!(caller.actor.subject, SERVICE);
    assert_eq!(caller.catalog_principal().unwrap().subject, "user-1");
    assert_eq!(caller.effective_permissions, BTreeSet::from([ECHO.into()]));
    assert_eq!(caller.expires_at.timestamp(), now + 30);
    let mut other = caller.clone();
    other.delegated_user.as_mut().unwrap().subject = "user-2".into();
    assert_eq!(caller.actor_key(), other.actor_key());
    assert_ne!(caller.admission_key(), other.admission_key());

    let peer = CallerRequestContext {
        route: CallerRoute::PeerForwarded,
        ..context
    };
    let trusted = TrustedCallerContext::new(caller.clone()).unwrap();
    assert!(
        auth.verify(credentials, peer, Some(&trusted))
            .await
            .is_err()
    );
    let owner = auth
        .verify(
            CallerCredentials {
                authorization: None,
                user_context: None,
            },
            peer,
            Some(&trusted),
        )
        .await
        .unwrap();
    auth.validate_forwarded_context(&owner, context.route, ECHO, true)
        .unwrap();
    for (route, operation, upgrade) in [
        (CallerRoute::Unary, ECHO, false),
        (CallerRoute::Discovery, ECHO, false),
        (CallerRoute::Files, ECHO, false),
        (CallerRoute::Streaming, "http:invoke", true),
        (CallerRoute::Streaming, ECHO, false),
    ] {
        assert!(
            auth.validate_forwarded_context(&owner, route, operation, upgrade)
                .is_err()
        );
    }
    let mut staff = owner;
    staff.actor.kind = CallerKind::Staff;
    staff.actor.issuer_namespace = namespace(Kind::Staff, "staff", STAFF);
    assert!(
        auth.validate_forwarded_context(&staff, context.route, ECHO, true)
            .is_err()
    );
}

#[tokio::test]
async fn proxy_proof_requires_the_pinned_live_transport_and_is_capped_by_its_expiry() {
    let mut cfg = config();
    cfg.mode = Mode::Proxy;
    let pin = [37; 32];
    let digest = SpkiSha256::from_bytes(pin).to_hex();
    cfg.proxy_spki_sha256 = vec![digest.clone()];
    cfg.validate(OIDC, true).unwrap();
    let endpoint = Endpoint::bind(&cfg);
    let verifier = Verifier::new(cfg);
    let now = Utc::now();
    let peer = VerifiedTransportIdentity {
        spki_sha256: pin,
        certificate_not_before: now - chrono::Duration::seconds(10),
        certificate_expires_at: now + chrono::Duration::seconds(12),
    };
    for bad in [
        VerifiedTransportIdentity {
            spki_sha256: [38; 32],
            ..peer
        },
        VerifiedTransportIdentity {
            certificate_not_before: now + chrono::Duration::seconds(8),
            ..peer
        },
        VerifiedTransportIdentity {
            certificate_expires_at: now,
            ..peer
        },
    ] {
        assert!(matches!(
            verifier
                .verify("unary", ECHO, false, None, "ref", None, Some(&bad))
                .await,
            Err(Refusal::UntrustedProxy)
        ));
    }
    let serve = async {
        let (mut socket, bytes) = endpoint.receive().await;
        let request: Request<'_> = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(request.proxy_spki_sha256, Some(digest.as_str()));
        let answer = serde_json::to_vec(&reply(&request, now.timestamp())).unwrap();
        socket.write_u32(answer.len() as u32).await.unwrap();
        socket.write_all(&answer).await.unwrap();
    };
    let (result, ()) = tokio::join!(
        verifier.verify("unary", ECHO, false, None, "ref", None, Some(&peer)),
        serve
    );
    assert_eq!(
        result.unwrap().expires_at.timestamp(),
        peer.certificate_expires_at.timestamp()
    );
}

#[tokio::test]
async fn no_network_for_missing_extra_ambiguous_or_unbound_input() {
    let verifier = Verifier::new(config());
    for (route, token, context) in [
        ("unknown", "x", None),
        ("unary", "", None),
        ("unary", "x,y", None),
        ("unary", "x y", None),
        ("unary", "x", Some("context")),
        ("discovery", "x", Some("context")),
        ("streaming", "x", None),
        ("streaming", "x", Some("")),
        ("streaming", "x", Some("a,b")),
        ("streaming", "x", Some("a\r\nb")),
        ("streaming", "x", Some("a b")),
        (
            "streaming",
            "x",
            Some("x".repeat(MAX_CALLER_CREDENTIAL_BYTES + 1).as_str()),
        ),
    ] {
        assert!(matches!(
            verifier
                .verify(route, ECHO, false, None, token, context, None)
                .await,
            Err(Refusal::InvalidInput)
        ));
    }
    let mut cfg = config();
    cfg.mode = Mode::Proxy;
    cfg.proxy_spki_sha256.push("a".repeat(64));
    let proxy = Verifier::new(cfg);
    assert!(matches!(
        proxy
            .verify("unary", ECHO, false, None, "x", None, None)
            .await,
        Err(Refusal::UntrustedProxy)
    ));
}

#[tokio::test]
async fn verifies_the_uid_before_sending_and_binds_the_reply_to_one_request() {
    let mut cfg = config();
    let endpoint = Endpoint::bind(&cfg);
    cfg.verifier_uid ^= 1;
    let wrong_uid = Verifier::new(cfg.clone());
    assert!(matches!(
        wrong_uid
            .verify("unary", ECHO, false, None, "unused", None, None)
            .await,
        Err(Refusal::UntrustedVerifier)
    ));
    let (mut empty, _) = endpoint.listener.accept().await.unwrap();
    assert_eq!(empty.read(&mut [0u8; 1]).await.unwrap(), 0);
    cfg.verifier_uid ^= 1;
    let verifier = Verifier::new(cfg);
    for route in ["unary", "streaming", "discovery"] {
        let context = (route == "streaming").then_some("opaque-context");
        let serve = async {
            let (mut socket, bytes) = endpoint.receive().await;
            let request: Request<'_> = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(request.route, route);
            assert_eq!(request.operation, ECHO);
            assert_eq!(request.is_upgrade, route == "streaming");
            assert_eq!(request.user_context, context);
            assert_eq!(request.credential, "opaque");
            assert_eq!(request.proxy_spki_sha256, None);
            let answer = serde_json::to_vec(&reply(&request, Utc::now().timestamp())).unwrap();
            socket.write_u32(answer.len() as u32).await.unwrap();
            socket.write_all(&answer).await.unwrap();
        };
        let (result, ()) = tokio::join!(
            verifier.verify(
                route,
                ECHO,
                route == "streaming",
                None,
                "opaque",
                context,
                None,
            ),
            serve
        );
        assert!(result.is_ok());
    }
}

#[tokio::test]
async fn holding_a_reply_never_queues_and_cancellation_drops_the_connection() {
    let cfg = config();
    let endpoint = Endpoint::bind(&cfg);
    let verifier = Verifier::new(cfg);
    let mut pending = Box::pin(verifier.verify("unary", ECHO, false, None, "opaque", None, None));
    let (mut socket, _) = tokio::select! {
        () = async { let _ = (&mut pending).await; } => panic!("unexpected verifier result"),
        read = endpoint.receive() => read,
    };
    assert!(matches!(
        verifier
            .verify("unary", ECHO, false, None, "second", None, None)
            .await,
        Err(Refusal::Capacity)
    ));
    drop(pending);
    assert_eq!(socket.read(&mut [0u8; 1]).await.unwrap(), 0);
    assert_eq!(verifier.slots.available_permits(), 1);
}

#[tokio::test]
async fn stalled_and_oversized_replies_fail_closed_without_retry() {
    let mut cfg = config();
    cfg.timeout_ms = 250;
    let endpoint = Endpoint::bind(&cfg);
    let verifier = Verifier::new(cfg);
    let hold = async {
        let (mut socket, _) = endpoint.receive().await;
        assert_eq!(socket.read(&mut [0u8; 1]).await.unwrap(), 0);
    };
    let (result, ()) = tokio::join!(
        verifier.verify("unary", ECHO, false, None, "opaque", None, None),
        hold
    );
    assert!(matches!(result, Err(Refusal::Unavailable)));
    let oversized = async {
        let (mut socket, _) = endpoint.receive().await;
        socket.write_u32(u32::MAX).await.unwrap();
    };
    let (result, ()) = tokio::join!(
        verifier.verify("unary", ECHO, false, None, "opaque", None, None),
        oversized
    );
    assert!(matches!(result, Err(Refusal::InvalidReply)));
    assert_eq!(verifier.slots.available_permits(), 1);
}
