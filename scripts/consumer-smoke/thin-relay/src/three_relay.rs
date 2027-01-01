use std::{
    error::Error,
    net::SocketAddr,
    path::Path,
    process::Stdio,
    sync::{Arc, atomic::Ordering},
    time::{Duration, SystemTime},
};

use axum::http::{Method, StatusCode};
use axum::{Router, middleware, routing::any};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use chrono::{Duration as ChronoDuration, Utc};
use hyper_util::rt::TokioIo;
use rcgen::ExtendedKeyUsagePurpose;
use rustls::pki_types::ServerName;
#[cfg(feature = "peer-tunnel-smoke")]
use std::sync::atomic::AtomicUsize;
#[cfg(feature = "peer-tunnel-smoke")]
use tokio::time::Instant;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
    process::{Child, Command},
    task::JoinHandle,
    time::{sleep, timeout},
};
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;
use tunnel_catalog::{
    CallerAuth, Catalog, CatalogFixture, CredentialRecord, FixtureDevice, GrantSpec,
    MembershipRecord, MembershipRole, OidcVerifier, PermissionSet, PrincipalIdentity, RedisCatalog,
    ServiceSpec, TenantRecord, UserRecord,
};
use tunnel_exit_node::oauth::{AccessTokenProvider, AuthError, DeviceCodeClient};
#[cfg(feature = "peer-tunnel-smoke")]
use tunnel_relay::startup::PeerCluster;
use tunnel_relay::{
    EmbeddedHttpMount, EmbeddedIngress, HttpForwardServeConfig, RelayOptions, ServeConfig,
    startup::ClusterRelay,
};
use tunnel_transport::{AcceptedSocketOptions, KeyProofVerifier, SpkiSha256, VerifiedOrigin};
#[cfg(feature = "peer-tunnel-smoke")]
use tunnel_transport::{
    PeerDestination, PeerTransportError, PeerTunnelConnectFuture, PeerTunnelConnector,
    PeerTunnelRoute,
};
use uuid::Uuid;

use super::{
    AUDIENCE, DEADLINE, ForwardedViewerCertificate, ISSUER, MOUNT_PATH, OriginState,
    SyntheticCaller, authority, inject_viewer_certificate, leaf, oauth_issuer, origin, request,
    write_credential,
};
use crate::redis_cluster::RedisCluster;

const GROUP_MOUNT_PATH: &str = "/group";
#[cfg(feature = "peer-tunnel-smoke")]
const PEER_TUNNEL_BEARER: &str = "Bearer synthetic-peer-tunnel";

#[cfg(feature = "peer-tunnel-smoke")]
struct SyntheticHostPeerTunnel {
    local_cluster: PeerCluster,
    owner_node_id: String,
    landing_node_id: String,
    landing_host: String,
    landing_port: u16,
    tls: Arc<rustls::ClientConfig>,
    owner_tunnel_attempts: Arc<AtomicUsize>,
    landing_tunnel_attempts: Arc<AtomicUsize>,
}

#[cfg(feature = "peer-tunnel-smoke")]
impl PeerTunnelConnector for SyntheticHostPeerTunnel {
    fn connect<'a>(&'a self, destination: &'a PeerDestination) -> PeerTunnelConnectFuture<'a> {
        Box::pin(async move {
            let Some(target_node_id) = destination.peer_id() else {
                return Err(PeerTransportError::InvalidLimits);
            };
            match self.local_cluster.remote(target_node_id) {
                Ok(None) => Ok(PeerTunnelRoute::Direct),
                Ok(Some("blue"))
                    if target_node_id == self.landing_node_id
                        || target_node_id == self.owner_node_id =>
                {
                    if target_node_id == self.owner_node_id {
                        self.owner_tunnel_attempts.fetch_add(1, Ordering::SeqCst);
                    } else {
                        self.landing_tunnel_attempts.fetch_add(1, Ordering::SeqCst);
                    }
                    let authorization = axum::http::HeaderValue::from_static(PEER_TUNNEL_BEARER);
                    let stream = tunnel_relay::connect_wss_peer_tunnel(
                        &self.landing_host,
                        self.landing_port,
                        target_node_id,
                        Some(authorization),
                        Arc::clone(&self.tls),
                        Instant::now() + DEADLINE,
                    )
                    .await?;
                    Ok(PeerTunnelRoute::Tunnel(stream))
                }
                Ok(Some(_)) => Err(PeerTransportError::PolicyRejected),
                Err(_) => Err(PeerTransportError::InvalidLimits),
            }
        })
    }
}

pub(super) async fn run() -> Result<(), Box<dyn Error + Send + Sync>> {
    let args = std::env::args_os().collect::<Vec<_>>();
    let cli_path = args
        .get(1)
        .ok_or("usage: consumer-smoke-thin-relay <exit-cli-path>")?;

    let tenant_id = Uuid::new_v4();
    let user_id = Uuid::new_v4();
    let ungranted_user_id = Uuid::new_v4();
    let device_id = Uuid::new_v4();
    let service_id = Uuid::new_v4();
    let group_id = Uuid::new_v4();
    let now = Utc::now();
    let incarnation = format!("fixture-{}", Uuid::new_v4());
    let namespace = format!("fixture-consumer-smoke-{}", Uuid::new_v4());

    // The device key proof and the viewer mTLS identity are separate synthetic
    // chains, roots, and algorithms.
    let device_ca = authority(&rcgen::PKCS_ML_DSA_65, "consumer smoke device CA");
    let device = leaf(
        &device_ca,
        &rcgen::PKCS_ML_DSA_65,
        "consumer smoke exit device",
        ExtendedKeyUsagePurpose::ClientAuth,
        Some(format!("urn:agent-tunnel:device:{device_id}")),
        false,
    );
    let viewer_ca = authority(&rcgen::PKCS_ECDSA_P256_SHA256, "consumer smoke viewer CA");
    let viewer = leaf(
        &viewer_ca,
        &rcgen::PKCS_ECDSA_P256_SHA256,
        "consumer smoke viewer",
        ExtendedKeyUsagePurpose::ClientAuth,
        Some(format!("urn:agent-tunnel:device:{device_id}")),
        false,
    );
    let server_ca = authority(&rcgen::PKCS_ECDSA_P256_SHA256, "consumer smoke server CA");
    let server = leaf(
        &server_ca,
        &rcgen::PKCS_ECDSA_P256_SHA256,
        "consumer smoke host",
        ExtendedKeyUsagePurpose::ServerAuth,
        None,
        true,
    );

    let caller_verifier = Arc::new(
        OidcVerifier::from_authenticator(ISSUER, AUDIENCE, SyntheticCaller)
            .expect("synthetic bearer verifier"),
    );
    let device_identity = tunnel_transport::leaf_identity_from_der(device.certificate.der())?;
    let mut fixture = CatalogFixture {
        tenants: vec![TenantRecord {
            tenant_id,
            display_name: "consumer smoke tenant".to_owned(),
            active: true,
        }],
        users: vec![
            UserRecord {
                user_id,
                display_name: "consumer smoke caller".to_owned(),
            },
            UserRecord {
                user_id: ungranted_user_id,
                display_name: "consumer smoke ungranted caller".to_owned(),
            },
        ],
        identities: vec![
            PrincipalIdentity {
                issuer: ISSUER.to_owned(),
                subject: "granted-subject".to_owned(),
                user_id,
            },
            PrincipalIdentity {
                issuer: ISSUER.to_owned(),
                subject: "ungranted-subject".to_owned(),
                user_id: ungranted_user_id,
            },
        ],
        memberships: vec![
            MembershipRecord {
                tenant_id,
                user_id,
                role: MembershipRole::Member,
                active: true,
            },
            MembershipRecord {
                tenant_id,
                user_id: ungranted_user_id,
                role: MembershipRole::Member,
                active: true,
            },
        ],
        devices: vec![FixtureDevice {
            tenant_id,
            device_id,
            owner_user_id: user_id,
            display_name: "consumer smoke exit".to_owned(),
            active: true,
            last_seen_at: Some(now),
        }],
        credentials: vec![CredentialRecord {
            tenant_id,
            device_id,
            credential_id: Uuid::new_v4(),
            spki_fingerprint: tunnel_transport::spki_sha256_from_der(device.certificate.der())?
                .to_hex(),
            serial: Some(device_identity.certificate_serial().to_owned()),
            not_before: now - ChronoDuration::minutes(1),
            expires_at: now + ChronoDuration::hours(1),
            revoked_at: None,
            active: true,
        }],
        services: vec![ServiceSpec {
            tenant_id,
            device_id,
            service_id,
            service_type: "http-forward".to_owned(),
            display_name: "consumer smoke fixed origin".to_owned(),
            capabilities: serde_json::json!({
                tunnel_relay::HTTP_FORWARD_PROFILE_CAPABILITY: "http-proxy-v1",
                tunnel_relay::service_capabilities::EXIT_NODE_GROUP_ID_CAPABILITY:
                    group_id.to_string(),
            }),
            version: 1,
            active: true,
        }],
        grants: vec![GrantSpec {
            tenant_id,
            principal_id: user_id,
            device_id,
            service_id,
            permissions: PermissionSet {
                operations: ["http:invoke".to_owned()].into_iter().collect(),
            },
            constraints: serde_json::json!({}),
            expires_at: Some(now + ChronoDuration::minutes(5)),
            active: true,
        }],
        ..CatalogFixture::default()
    };

    let overlap = args.get(2).is_some_and(|arg| arg == "--overlap");
    let sibling = Uuid::new_v4();
    if overlap {
        fixture.devices.push(FixtureDevice {
            device_id: sibling,
            display_name: "other owner".into(),
            ..fixture.devices[0].clone()
        });
        fixture.services.push(ServiceSpec {
            device_id: sibling,
            ..fixture.services[0].clone()
        });
        fixture.grants.push(GrantSpec {
            device_id: sibling,
            ..fixture.grants[0].clone()
        });
    }

    let redis = RedisCluster::start(&namespace).await?;
    assert_eq!(
        redis.primary_count(),
        3,
        "fixture has three Redis primaries"
    );
    let open_bootstrap = || {
        RedisCatalog::connect_partition_for_first_activation(
            &redis.owner_url,
            &namespace,
            &incarnation,
            redis.tls.clone(),
        )
    };
    // The published API provisions once. Current sources must additionally
    // handle three hosts racing during their first activation.
    #[cfg(not(feature = "peer-tunnel-smoke"))]
    {
        let catalog = open_bootstrap().await?;
        catalog.activate_first_deployment_incarnation().await?;
        catalog.provision_initial_catalog(&fixture).await?;
    }
    #[cfg(feature = "peer-tunnel-smoke")]
    {
        let (bootstrap_a, bootstrap_b, bootstrap_c) =
            tokio::try_join!(open_bootstrap(), open_bootstrap(), open_bootstrap())?;
        let (ready_a, ready_b, ready_c) = tokio::join!(
            bootstrap_catalog(bootstrap_a, fixture.clone()),
            bootstrap_catalog(bootstrap_b, fixture.clone()),
            bootstrap_catalog(bootstrap_c, fixture.clone()),
        );
        ready_a?;
        ready_b?;
        ready_c?;
    }

    let catalog_a = connect_catalog(&redis, &namespace, &incarnation).await?;
    let catalog_b = connect_catalog(&redis, &namespace, &incarnation).await?;
    let catalog_c = connect_catalog(&redis, &namespace, &incarnation).await?;
    let catalog_queries = connect_catalog(&redis, &namespace, &incarnation).await?;

    let origin_state = Arc::new(OriginState::default());
    let origin_listener = TcpListener::bind("127.0.0.1:0").await?;
    let origin_address = origin_listener.local_addr()?;
    let origin_router = Router::new()
        .fallback(any(origin))
        .with_state(Arc::clone(&origin_state));
    let origin_task = tokio::spawn(async move {
        axum::serve(origin_listener, origin_router)
            .await
            .expect("serve disposable local origin");
    });

    let files = tempfile::tempdir()?;
    let device_ca_file = write_credential(&files, "device-ca.pem", &device_ca.certificate.pem());
    let node_ports = free_peer_ports(3).await?;
    #[cfg(feature = "peer-tunnel-smoke")]
    let owner_cluster = PeerCluster::new("blue")?;
    #[cfg(feature = "peer-tunnel-smoke")]
    let ingress_cluster = PeerCluster::new("red")?;
    #[cfg(feature = "peer-tunnel-smoke")]
    let owner_node_id = owner_cluster.node_id("owner")?;
    #[cfg(feature = "peer-tunnel-smoke")]
    let ingress_node_id = ingress_cluster.node_id("edge")?;
    #[cfg(feature = "peer-tunnel-smoke")]
    let landing_node_id = owner_cluster.node_id("landing")?;
    #[cfg(not(feature = "peer-tunnel-smoke"))]
    let owner_node_id = "relay-a".to_owned();
    #[cfg(not(feature = "peer-tunnel-smoke"))]
    let ingress_node_id = "relay-b".to_owned();
    #[cfg(not(feature = "peer-tunnel-smoke"))]
    let landing_node_id = "relay-c".to_owned();
    let host_c_listener = TcpListener::bind("127.0.0.1:0").await?;
    #[cfg(feature = "peer-tunnel-smoke")]
    let host_c_address = host_c_listener.local_addr()?;
    let viewer_tls = tunnel_transport::load_client_config_from_pem_with_alpn(
        viewer.certificate.pem().as_bytes(),
        viewer.key.serialize_pem().as_bytes(),
        server_ca.certificate.pem().as_bytes(),
        &[b"http/1.1"],
    )?;
    let host_tls = tunnel_transport::load_server_config_from_pem_with_alpn(
        server.certificate.pem().as_bytes(),
        server.key.serialize_pem().as_bytes(),
        Some(viewer_ca.certificate.pem().as_bytes()),
        &[b"http/1.1"],
    )?;
    #[cfg(feature = "peer-tunnel-smoke")]
    let peer_tunnel_auth_attempts = Arc::new(AtomicUsize::new(0));
    #[cfg(feature = "peer-tunnel-smoke")]
    let peer_tunnel_auth_successes = Arc::new(AtomicUsize::new(0));
    #[cfg(feature = "peer-tunnel-smoke")]
    let peer_tunnel_auth_rejections = Arc::new(AtomicUsize::new(0));
    #[cfg(feature = "peer-tunnel-smoke")]
    let owner_tunnel_attempts = Arc::new(AtomicUsize::new(0));
    #[cfg(feature = "peer-tunnel-smoke")]
    let landing_tunnel_attempts = Arc::new(AtomicUsize::new(0));
    #[cfg(feature = "peer-tunnel-smoke")]
    let peer_tunnel_connector: Arc<dyn PeerTunnelConnector> = Arc::new(SyntheticHostPeerTunnel {
        local_cluster: ingress_cluster.clone(),
        owner_node_id: owner_node_id.clone(),
        landing_node_id: landing_node_id.clone(),
        landing_host: "localhost".to_owned(),
        landing_port: host_c_address.port(),
        tls: Arc::clone(&viewer_tls),
        owner_tunnel_attempts: Arc::clone(&owner_tunnel_attempts),
        landing_tunnel_attempts: Arc::clone(&landing_tunnel_attempts),
    });
    let relay_a_config = relay_config(
        &owner_node_id,
        node_ports[0],
        &node_ports,
        &redis.owner_url,
        &namespace,
        &incarnation,
        &device_ca_file,
    )?;
    let ingress_builder = relay_config_builder(
        &ingress_node_id,
        node_ports[1],
        &node_ports,
        &redis.owner_url,
        &namespace,
        &incarnation,
        &device_ca_file,
    );
    #[cfg(feature = "peer-tunnel-smoke")]
    let ingress_builder = ingress_builder.with_peer_tunnel_connector(peer_tunnel_connector);
    let relay_b_config = ingress_builder.build()?;
    let relay_c_config = relay_config(
        &landing_node_id,
        node_ports[2],
        &node_ports,
        &redis.owner_url,
        &namespace,
        &incarnation,
        &device_ca_file,
    )?;

    let (relay_a, ingress_a) = start_relay(
        &relay_a_config,
        catalog_a,
        Arc::clone(&caller_verifier),
        device_id,
        service_id,
        group_id,
    )
    .await?;
    let (relay_c, ingress_c) = start_relay(
        &relay_c_config,
        catalog_c,
        Arc::clone(&caller_verifier),
        device_id,
        service_id,
        group_id,
    )
    .await?;

    let viewer_verifier = Arc::new(KeyProofVerifier::from_client_ca_pem(
        viewer_ca.certificate.pem().as_bytes(),
    )?);
    let viewer_pin = tunnel_transport::spki_sha256_from_der(viewer.certificate.der())?;
    let viewer_header = format!(":{}:", STANDARD.encode(viewer.certificate.der()));
    let ingress_a =
        ingress_a.with_request_filter(viewer_filter(Arc::clone(&viewer_verifier), device_id));
    let ingress_c =
        ingress_c.with_request_filter(viewer_filter(Arc::clone(&viewer_verifier), device_id));
    #[cfg(feature = "peer-tunnel-smoke")]
    let ingress_c = {
        let auth_attempts = Arc::clone(&peer_tunnel_auth_attempts);
        let auth_successes = Arc::clone(&peer_tunnel_auth_successes);
        let auth_rejections = Arc::clone(&peer_tunnel_auth_rejections);
        let expected_owner = owner_node_id.clone();
        let expected_landing = landing_node_id.clone();
        let peer_tunnel = relay_c.cluster_peer_tunnel(move |parts| {
            auth_attempts.fetch_add(1, Ordering::SeqCst);
            let authorization = parts
                .headers
                .get(axum::http::header::AUTHORIZATION)
                .and_then(|value| value.to_str().ok());
            let target = parts
                .headers
                .get("x-agentuplink-peer-target")
                .and_then(|value| value.to_str().ok());
            if parts.extensions.get::<VerifiedOrigin>().is_none()
                || authorization != Some(PEER_TUNNEL_BEARER)
                || (target != Some(expected_owner.as_str())
                    && target != Some(expected_landing.as_str()))
            {
                auth_rejections.fetch_add(1, Ordering::SeqCst);
                return Err(StatusCode::FORBIDDEN);
            }
            auth_successes.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })?;
        ingress_c.with_peer_tunnel(peer_tunnel)
    };
    let (host_a_address, host_a_cancel, host_a_task) = start_host(
        ingress_a.router(),
        &viewer_header,
        Arc::clone(&host_tls),
        viewer_pin,
    )
    .await?;
    let (host_c_address, host_c_cancel, host_c_task) = start_host_on(
        host_c_listener,
        ingress_c.router(),
        &viewer_header,
        Arc::clone(&host_tls),
        viewer_pin,
    )
    .await?;

    #[cfg(feature = "peer-tunnel-smoke")]
    {
        let rejected_tunnel = tunnel_relay::connect_wss_peer_tunnel(
            "localhost",
            host_c_address.port(),
            &owner_node_id,
            Some(axum::http::HeaderValue::from_static(
                "Bearer wrong-peer-fixture",
            )),
            Arc::clone(&viewer_tls),
            Instant::now() + DEADLINE,
        )
        .await;
        assert!(
            rejected_tunnel.is_err(),
            "the synthetic host verifier refuses an invalid bearer"
        );
        assert_eq!(peer_tunnel_auth_attempts.load(Ordering::SeqCst), 1);
        assert_eq!(peer_tunnel_auth_rejections.load(Ordering::SeqCst), 1);
        assert_eq!(peer_tunnel_auth_successes.load(Ordering::SeqCst), 0);
    }

    let (relay_b, ingress_b) = start_relay(
        &relay_b_config,
        catalog_b,
        Arc::clone(&caller_verifier),
        device_id,
        service_id,
        group_id,
    )
    .await?;
    let ingress_b =
        ingress_b.with_request_filter(viewer_filter(Arc::clone(&viewer_verifier), device_id));
    let (host_b_address, host_b_cancel, host_b_task) = start_host(
        ingress_b.router().merge(oauth_issuer()),
        &viewer_header,
        Arc::clone(&host_tls),
        viewer_pin,
    )
    .await?;
    // A replacement fleet has a separate private network and port policy.
    // Both fleets use the same partition and incarnation throughout.
    let other_ports = free_peer_ports(3).await?;
    let other_catalog = Arc::new((*catalog_queries).clone().with_peer_lease_scope("green")?);
    let mut replacements = Vec::new();
    #[cfg(feature = "peer-tunnel-smoke")]
    let replacement_cluster = PeerCluster::new("green")?;
    for (instance, port) in ["relay-d", "relay-e", "relay-f"]
        .into_iter()
        .zip(&other_ports)
    {
        #[cfg(feature = "peer-tunnel-smoke")]
        let node_id = replacement_cluster.node_id(instance)?;
        #[cfg(not(feature = "peer-tunnel-smoke"))]
        let node_id = instance.to_owned();
        let config = relay_config(
            &node_id,
            *port,
            &other_ports,
            &redis.owner_url,
            &namespace,
            &incarnation,
            &device_ca_file,
        )?;
        let (relay, _) = start_relay(
            &config,
            Arc::clone(&other_catalog),
            Arc::clone(&caller_verifier),
            device_id,
            service_id,
            group_id,
        )
        .await?;
        replacements.push(relay);
    }

    // Local readiness alone can be true before membership converges.
    // Require both other peers on every node before dispatching any request.
    for relay in [&relay_a, &relay_b, &relay_c]
        .into_iter()
        .chain(&replacements)
    {
        let peers = relay.running.peer_runtime().ok_or("missing peer runtime")?;
        let evidence = peers.peer_readiness().ok_or("missing peer readiness")?;
        timeout(DEADLINE, async {
            loop {
                let routes = evidence.snapshot();
                if routes.routes_known
                    && routes.required_routes == 2
                    && routes.reachable_routes == 2
                    && routes.capacity_ready_routes == 2
                    && relay.running.readiness().is_ready()
                {
                    break;
                }
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .map_err(|_| format!("peer routes did not converge: {:?}", evidence.snapshot()))?;
    }
    #[cfg(feature = "peer-tunnel-smoke")]
    {
        assert!(owner_tunnel_attempts.load(Ordering::SeqCst) > 0);
        assert!(landing_tunnel_attempts.load(Ordering::SeqCst) > 0);
        assert!(peer_tunnel_auth_successes.load(Ordering::SeqCst) > 0);
        assert!(
            peer_tunnel_auth_attempts.load(Ordering::SeqCst)
                > peer_tunnel_auth_successes.load(Ordering::SeqCst)
        );
        assert_eq!(peer_tunnel_auth_rejections.load(Ordering::SeqCst), 1);
        println!(
            "WSS reached both the owner and landing peers and rejected the invalid synthetic bearer"
        );
    }
    assert_eq!(catalog_queries.live_peer_leases().await?.len(), 3);
    assert_eq!(other_catalog.live_peer_leases().await?.len(), 3);
    println!("All six directed private peer routes are reachable in each isolated network");

    let device_certificate = write_credential(&files, "device.pem", &device.certificate.pem());
    let device_key = write_credential(&files, "device-key.pem", &device.key.serialize_pem());
    let viewer_certificate = write_credential(&files, "viewer.pem", &viewer.certificate.pem());
    let viewer_key = write_credential(&files, "viewer-key.pem", &viewer.key.serialize_pem());
    let server_ca_path = write_credential(&files, "server-ca.pem", &server_ca.certificate.pem());
    let origin_config = format!("http://{origin_address}");
    // A TCP pass-through keeps the TLS origin and device config unchanged.
    // Switching the target only affects new connections. Existing sockets
    // stay connected to A until its relay explicitly releases this exit.
    let front = TcpListener::bind("127.0.0.1:0").await?;
    let viewer_address = front.local_addr()?;
    let (target, destination) = tokio::sync::watch::channel(host_a_address);
    let front_task = tokio::spawn(async move {
        while let Ok((mut downstream, _)) = front.accept().await {
            let address = *destination.borrow();
            tokio::spawn(async move {
                let mut upstream = tokio::net::TcpStream::connect(address).await?;
                tokio::io::copy_bidirectional(&mut downstream, &mut upstream).await
            });
        }
    });
    let exit_config = write_exit_config(
        &files,
        "exit.toml",
        device_id,
        service_id,
        viewer_address,
        &device_certificate,
        &device_key,
        &viewer_certificate,
        &viewer_key,
        &server_ca_path,
        &origin_config,
    )?;

    let tcp = tokio::net::TcpStream::connect(host_b_address).await?;
    let tls = TlsConnector::from(Arc::clone(&viewer_tls))
        .connect(ServerName::try_from("localhost")?, tcp)
        .await?;
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls)).await?;
    let connection_task = tokio::spawn(async move { connection.await });

    let resource = format!("https://localhost:{}", host_b_address.port());
    let mut oauth = DeviceCodeClient::with_tls(
        &format!("{resource}/issuer/start"),
        &format!("{resource}/issuer/token"),
        "local-client",
        viewer_tls,
    )?
    .with_scope("offline_access http:invoke")?
    .with_audience("consumer-smoke-service")?
    .sign_in(&resource, |_| {})
    .await?;
    let initial_access = oauth.access_token(&resource, false).await?;

    let get_nonce = Uuid::new_v4();
    let get_path = format!("/tunnel/fixed/read?nonce={get_nonce}");
    let (status, _body) = request(
        &mut sender,
        Method::GET,
        &get_path,
        Some(initial_access.expose()),
        None,
        b"",
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(origin_state.requests.load(Ordering::SeqCst), 0);
    let accepted_access = oauth.access_token(&resource, true).await?;
    assert_eq!(accepted_access.expose(), "opaque-fixture");

    // The call must stay pending while there is no owner. No shim retry,
    // no reconnect of the caller and no body forwarded until discovery.
    let early = Uuid::new_v4();
    let (mut exit, response) = {
        let pending = request(
            &mut sender,
            Method::POST,
            "/tunnel/group/write",
            Some(accepted_access.expose()),
            None,
            early.as_bytes(),
        );
        tokio::pin!(pending);
        assert!(
            timeout(Duration::from_millis(500), &mut pending)
                .await
                .is_err()
        );
        assert_eq!(origin_state.requests.load(Ordering::SeqCst), 0);
        let (exit, response) = tokio::join!(start_exit(cli_path, &exit_config), pending);
        (exit?, response)
    };
    assert_eq!(response.0, StatusCode::CREATED);
    assert_eq!(response.1, early.as_bytes());
    assert_eq!(origin_state.requests.load(Ordering::SeqCst), 1);
    wait_for_owner(&*catalog_queries, tenant_id, device_id, &owner_node_id).await?;
    wait_for_owner(&*other_catalog, tenant_id, device_id, &owner_node_id).await?;
    for relay in replacements {
        relay.shutdown().await?;
    }
    assert!(other_catalog.live_peer_leases().await?.is_empty());
    assert_eq!(catalog_queries.live_peer_leases().await?.len(), 3);

    let (status, body) = request(
        &mut sender,
        Method::GET,
        &get_path,
        Some(accepted_access.expose()),
        None,
        b"",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, format!("GET /read?nonce={get_nonce}").as_bytes());

    let mut post_body = b"consumer-smoke\0binary\xff".to_vec();
    post_body.extend_from_slice(Uuid::new_v4().as_bytes());
    post_body.extend_from_slice(&[0x00, 0x7f, 0xfe]);
    let (status, body) = request(
        &mut sender,
        Method::POST,
        "/tunnel/fixed/write",
        Some(accepted_access.expose()),
        None,
        &post_body,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(body, post_body);

    if overlap {
        // Hold an independently authorized sibling in a different directory.
        // A successful write must reach the live CLI before that lease ends.
        let claim = catalog_queries
            .claim_owner(&tunnel_catalog::OwnerClaimRequest {
                deployment_incarnation: incarnation.clone(),
                tenant_id,
                device_id: sibling,
                node_id: "other-relay".into(),
                boot_id: "other-boot".into(),
                session_id: "other-session".into(),
                lease_expires_at: Utc::now() + ChronoDuration::seconds(30),
            })
            .await?;
        // A live lease on an unreachable sibling cannot stand in for
        // capacity in the withdrawing relay's own directory.
        #[cfg(feature = "early-handoff")]
        assert!(
            !relay_a
                .running
                .handoff_idle_exit(tenant_id, device_id, sibling)
                .await
        );
        let before = origin_state.requests.load(Ordering::SeqCst);
        let (status, body) = timeout(
            Duration::from_secs(4),
            request(
                &mut sender,
                Method::POST,
                "/tunnel/group/write",
                Some(accepted_access.expose()),
                None,
                &post_body,
            ),
        )
        .await?;
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(body, post_body);
        assert_eq!(origin_state.requests.load(Ordering::SeqCst), before + 1);
        assert!(catalog_queries.release_owner(&claim.token).await?);
        catalog_queries
            .revoke_grant(tenant_id, user_id, sibling, service_id, Utc::now())
            .await?;
    }

    let group_nonce = Uuid::new_v4();
    let group_path = format!("/tunnel/group/group-read?nonce={group_nonce}");
    let (status, body) = request(
        &mut sender,
        Method::GET,
        &group_path,
        Some(accepted_access.expose()),
        None,
        b"",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        format!("GET /group-read?nonce={group_nonce}").as_bytes()
    );

    let before_denials = origin_state.requests.load(Ordering::SeqCst);
    let (status, _) = request(
        &mut sender,
        Method::GET,
        "/tunnel/fixed/denied",
        Some("wrong-token"),
        None,
        b"",
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = request(
        &mut sender,
        Method::GET,
        "/tunnel/fixed/denied",
        Some("opaque-ungranted"),
        None,
        b"",
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    for (name, value) in [
        ("cookie", "synthetic-cookie"),
        ("x-authorization", "synthetic-workload-token"),
        ("proxy-authorization", "synthetic-proxy-token"),
    ] {
        let (status, _) = request(
            &mut sender,
            Method::GET,
            "/tunnel/fixed/denied",
            Some("opaque-fixture"),
            Some((name, value)),
            b"",
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{name} is refused");
    }
    let (status, _) = request(
        &mut sender,
        Method::GET,
        "/tunnel/fixed/denied",
        Some("opaque-fixture"),
        Some(("x-destination-host", "invalid.example.test")),
        b"",
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    for (name, value) in [
        ("x-exit-node-id", device_id.to_string()),
        ("x-exit-node-group-id", group_id.to_string()),
        ("x-service-id", service_id.to_string()),
    ] {
        let (status, _) = request(
            &mut sender,
            Method::GET,
            "/tunnel/group/selector-denied",
            Some("opaque-fixture"),
            Some((name, &value)),
            b"",
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{name} is refused");
    }
    assert_eq!(origin_state.requests.load(Ordering::SeqCst), before_denials);

    // Neither restarting the CLI nor dropping a socket can satisfy this check.
    let nonce = Uuid::new_v4();
    let pending = request(
        &mut sender,
        Method::POST,
        "/tunnel/fixed/in-flight",
        Some(accepted_access.expose()),
        None,
        nonce.as_bytes(),
    );
    // Poll withdrawal on the landing relay while a POST is outstanding
    // on a different owner. Cancel the withdrawal after delivery because
    // this fixture also uses the landing relay as the next active owner.
    #[cfg(feature = "peer-tunnel-smoke")]
    let mut withdrawal = Box::pin(ingress_c.drain_peer_tunnels(Duration::from_secs(5)));
    let drain = async {
        timeout(DEADLINE, origin_state.started.notified())
            .await
            .expect("POST reached exit");
        target.send(host_c_address).expect("front listener active");
        let release = async {
            while relay_a.running.readiness().is_ready() {
                tokio::task::yield_now().await;
            }
            #[cfg(feature = "peer-tunnel-smoke")]
            assert!(
                timeout(Duration::from_millis(100), &mut withdrawal)
                    .await
                    .is_err(),
                "landing relay retired an upgraded stream during a remote POST"
            );
            origin_state.release.notify_one();
        };
        let (report, ()) =
            tokio::join!(relay_a.running.drain_exits(Duration::from_secs(5)), release,);
        report.expect("drain started")
    };
    let ((status, body), report) = tokio::join!(pending, drain);
    #[cfg(feature = "peer-tunnel-smoke")]
    drop(withdrawal);
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(&body[..], nonce.as_bytes());
    assert!(report.all_gone);
    assert_eq!((report.idle, report.cut), (1, 0));
    assert_eq!(report.peer_responses_pending, Some(0));
    assert_eq!(report.peer_writer_failures, Some(0));
    assert!(!relay_a.running.readiness().is_ready());
    println!(
        "Agent handoff: one idle release, zero forced cuts in {:?}",
        report.elapsed
    );
    wait_for_owner(&*catalog_queries, tenant_id, device_id, &landing_node_id).await?;
    let switched_nonce = Uuid::new_v4();
    let (status, body) = request(
        &mut sender,
        Method::GET,
        &format!("/tunnel/fixed/after-switch?nonce={switched_nonce}"),
        Some(accepted_access.expose()),
        None,
        b"",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        format!("GET /after-switch?nonce={switched_nonce}").as_bytes()
    );
    let switched_group_nonce = Uuid::new_v4();
    let (status, body) = request(
        &mut sender,
        Method::GET,
        &format!("/tunnel/group/after-group-switch?nonce={switched_group_nonce}"),
        Some(accepted_access.expose()),
        None,
        b"",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        format!("GET /after-group-switch?nonce={switched_group_nonce}").as_bytes()
    );

    let principal = catalog_queries
        .resolve_consumer(ISSUER, "granted-subject", None)
        .await?
        .ok_or("synthetic caller was not in the catalog")?;
    // Hold new connections until the revocation is visible. Keep the same CLI.
    let hold = TcpListener::bind("127.0.0.1:0").await?;
    target.send(hold.local_addr()?)?;
    let report = relay_c.running.drain_exits(Duration::from_secs(2)).await?;
    assert!(report.all_gone && report.cut == 0);
    wait_for_no_owner(&*catalog_queries, tenant_id, device_id).await?;
    {
        let pending = request(
            &mut sender,
            Method::POST,
            "/tunnel/group/write",
            Some(accepted_access.expose()),
            None,
            b"revoked-during-wait",
        );
        tokio::pin!(pending);
        assert!(
            timeout(Duration::from_millis(400), &mut pending)
                .await
                .is_err()
        );
        catalog_queries
            .revoke_grant(tenant_id, user_id, device_id, service_id, Utc::now())
            .await?;
        let (status, _) = timeout(Duration::from_secs(3), pending).await?;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }
    // Keep the original negative tests with a live, reachable device.
    target.send(host_b_address)?;
    drop(hold);
    wait_for_owner(&*catalog_queries, tenant_id, device_id, &ingress_node_id).await?;
    assert!(
        catalog_queries
            .authorize(&principal, device_id, service_id, Utc::now(), Utc::now())
            .await?
            .is_none(),
        "catalog query observes grant revocation"
    );
    let (status, _) = request(
        &mut sender,
        Method::GET,
        "/tunnel/fixed/revoked",
        Some("opaque-fixture"),
        None,
        b"",
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = request(
        &mut sender,
        Method::GET,
        "/tunnel/group/revoked",
        Some("opaque-fixture"),
        None,
        b"",
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(
        origin_state.requests.load(Ordering::SeqCst),
        7 + usize::from(overlap),
        "no replay"
    );
    assert!(
        !origin_state.leaked_credentials.load(Ordering::SeqCst),
        "caller credentials never reach the fixed origin"
    );
    assert_eq!(
        oauth.access_token(&resource, true).await.unwrap_err(),
        AuthError::SignedOut,
        "the synthetic issuer refuses the rotated refresh token"
    );
    assert!(oauth.access_token(&resource, false).await.is_err());

    stop_exit(&mut exit).await?;
    wait_for_no_owner(&*catalog_queries, tenant_id, device_id).await?;
    front_task.abort();
    connection_task.abort();
    // B still needs the landing host on C to finish peer shutdown. Retire
    // the caller first, then its owner, and the landing service last.
    for (role, relay) in [
        ("ingress", relay_b),
        ("owner", relay_a),
        ("landing", relay_c),
    ] {
        relay
            .shutdown()
            .await
            .map_err(|error| format!("{role} shutdown failed: {error}"))?;
    }
    stop_host(host_b_cancel, host_b_task).await?;
    stop_host(host_a_cancel, host_a_task).await?;
    stop_host(host_c_cancel, host_c_task).await?;
    origin_task.abort();

    println!(
        "consumer smoke passed: real exit CLI, three relays, TLS Redis Cluster, remote fixed-origin GET/POST, viewer mTLS, OAuth, LET_GO, switchover, denial, revocation"
    );
    Ok(())
}

async fn connect_catalog(
    redis: &RedisCluster,
    namespace: &str,
    incarnation: &str,
) -> Result<Arc<RedisCatalog>, Box<dyn Error + Send + Sync>> {
    Ok(Arc::new(
        RedisCatalog::connect_partition(
            &redis.owner_url,
            namespace,
            incarnation,
            redis.tls.clone(),
        )
        .await?,
    ))
}

#[cfg(feature = "peer-tunnel-smoke")]
async fn bootstrap_catalog(
    catalog: RedisCatalog,
    records: CatalogFixture,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    tunnel_relay::startup::ensure_embedded_catalog_ready_with(&catalog, || {
        Ok::<_, tunnel_relay::startup::StartupError>(records)
    })
    .await?;
    Ok(())
}

fn relay_config(
    node_id: &str,
    peer_port: u16,
    all_peer_ports: &[u16],
    redis_url: &str,
    namespace: &str,
    incarnation: &str,
    device_ca_path: &str,
) -> Result<ServeConfig, Box<dyn Error + Send + Sync>> {
    Ok(relay_config_builder(
        node_id,
        peer_port,
        all_peer_ports,
        redis_url,
        namespace,
        incarnation,
        device_ca_path,
    )
    .build()?)
}

fn relay_config_builder(
    node_id: &str,
    peer_port: u16,
    all_peer_ports: &[u16],
    redis_url: &str,
    namespace: &str,
    incarnation: &str,
    device_ca_path: &str,
) -> tunnel_relay::EmbeddedRedisClusterBuilder {
    let address = SocketAddr::from(([127, 0, 0, 1], peer_port));
    tunnel_relay::EmbeddedRedisClusterBuilder::new(redis_url, namespace, incarnation, node_id)
        .with_deployment_id("consumer-smoke-deployment")
        .with_peer_bind(address)
        .with_peer_advertise(address)
        .with_allowed_peer_ports(all_peer_ports.to_vec())
        .with_membership_timing(30, 10, 3)
        .with_leave_seconds(5)
        .with_relay_hostnames(vec!["localhost".into()])
        .with_device_ca_path(device_ca_path)
        .with_path_prefix("/tunnel")
}

async fn start_relay(
    config: &ServeConfig,
    catalog: Arc<RedisCatalog>,
    verifier: Arc<OidcVerifier>,
    device_id: Uuid,
    service_id: Uuid,
    group_id: Uuid,
) -> Result<(ClusterRelay, EmbeddedIngress), Box<dyn Error + Send + Sync>> {
    let caller_auth = Arc::new(CallerAuth::oidc(Arc::clone(&verifier))?);
    let mount = EmbeddedHttpMount::new_with_caller_auth(
        MOUNT_PATH,
        device_id,
        service_id,
        Arc::clone(&caller_auth),
    )?;
    let group_mount = EmbeddedHttpMount::new_group_with_caller_auth(
        GROUP_MOUNT_PATH,
        group_id,
        service_id,
        Arc::clone(&caller_auth),
    )?
    .with_owner_discovery_wait(Duration::from_secs(10))?;
    let exports = HttpForwardServeConfig {
        profiles: vec!["http-proxy-v1".to_owned()],
        request_body_bytes: None,
        response_body_bytes: None,
        deadline_seconds: Some(20),
        public_url: None,
        mounts: Vec::new(),
    }
    .exports()?
    .with_embedded_http_mounts(vec![mount, group_mount])?;
    #[cfg(not(feature = "peer-tunnel-smoke"))]
    let (relay, _credentials) = tunnel_relay::startup::start_embedded_with_inputs(
        config,
        RelayOptions::new_with_caller_auth(caller_auth),
        catalog,
        exports,
    )
    .await?;
    #[cfg(feature = "peer-tunnel-smoke")]
    let relay = tunnel_relay::startup::start_embedded_cluster(
        config,
        RelayOptions::new_with_caller_auth(caller_auth),
        catalog,
        Some(exports),
        None,
    )
    .await?;
    let ingress = relay
        .running
        .embedded()
        .ok_or("embedded cluster relay did not expose ingress")?
        .clone()
        .with_attachment_ticket_header("x-consumer-smoke-attachment")?;
    Ok((relay, ingress))
}

fn viewer_filter(
    verifier: Arc<KeyProofVerifier>,
    device_id: Uuid,
) -> impl Fn(&mut axum::http::request::Parts) -> Result<(), StatusCode> + Clone + Send + Sync + 'static
{
    let expected_device_id = device_id.to_string();
    move |parts| {
        if parts.extensions.get::<VerifiedOrigin>().is_none() {
            return Err(StatusCode::FORBIDDEN);
        }
        let Ok(chain) = EmbeddedIngress::parse_rfc9440_viewer_certificate_chain(&parts.headers)
        else {
            return Err(StatusCode::FORBIDDEN);
        };
        let Ok(identity) = verifier.verify_device_certificate_chain(&chain, SystemTime::now())
        else {
            return Err(StatusCode::FORBIDDEN);
        };
        if !identity.role().is_device() || identity.role().id() != expected_device_id {
            return Err(StatusCode::FORBIDDEN);
        }
        parts.extensions.remove::<VerifiedOrigin>();
        EmbeddedIngress::remove_rfc9440_viewer_certificate_headers(&mut parts.headers);
        Ok(())
    }
}

async fn start_host(
    ingress: Router,
    viewer_header: &str,
    tls: Arc<rustls::ServerConfig>,
    viewer_pin: SpkiSha256,
) -> Result<
    (
        SocketAddr,
        CancellationToken,
        JoinHandle<Result<(), tunnel_transport::TransportError>>,
    ),
    Box<dyn Error + Send + Sync>,
> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    start_host_on(listener, ingress, viewer_header, tls, viewer_pin).await
}

async fn start_host_on(
    listener: TcpListener,
    ingress: Router,
    viewer_header: &str,
    tls: Arc<rustls::ServerConfig>,
    viewer_pin: SpkiSha256,
) -> Result<
    (
        SocketAddr,
        CancellationToken,
        JoinHandle<Result<(), tunnel_transport::TransportError>>,
    ),
    Box<dyn Error + Send + Sync>,
> {
    let router = ingress.layer(middleware::from_fn_with_state(
        ForwardedViewerCertificate(viewer_header.to_owned()),
        inject_viewer_certificate,
    ));
    let address = listener.local_addr()?;
    let cancel = CancellationToken::new();
    let task = tokio::spawn(tunnel_transport::serve_with_pinned_origin(
        listener,
        router,
        tls,
        cancel.clone(),
        AcceptedSocketOptions::default(),
        Arc::from([viewer_pin]),
    ));
    Ok((address, cancel, task))
}

async fn stop_host(
    cancel: CancellationToken,
    task: JoinHandle<Result<(), tunnel_transport::TransportError>>,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    cancel.cancel();
    task.await??;
    Ok(())
}

async fn free_peer_ports(count: usize) -> Result<Vec<u16>, Box<dyn Error + Send + Sync>> {
    let mut listeners = Vec::with_capacity(count);
    for _ in 0..count {
        listeners.push(TcpListener::bind("127.0.0.1:0").await?);
    }
    let ports = listeners
        .iter()
        .map(|listener| listener.local_addr().map(|address| address.port()))
        .collect::<Result<Vec<_>, _>>()?;
    drop(listeners);
    Ok(ports)
}

async fn start_exit(
    cli_path: &std::ffi::OsStr,
    config_path: &Path,
) -> Result<Child, Box<dyn Error + Send + Sync>> {
    let mut child = Command::new(cli_path)
        .arg(config_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()?;
    let stdout = child.stdout.take().ok_or("exit CLI has no stdout")?;
    let mut ready = String::new();
    timeout(DEADLINE, BufReader::new(stdout).read_line(&mut ready)).await??;
    if ready.trim() != "READY" {
        let status = child.wait().await?;
        return Err(format!("exit CLI failed before ready: {status}").into());
    }
    Ok(child)
}

async fn stop_exit(child: &mut Child) -> Result<(), Box<dyn Error + Send + Sync>> {
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(b"stop\n").await?;
        stdin.shutdown().await?;
    }
    let status = timeout(DEADLINE, child.wait()).await??;
    if !status.success() {
        return Err(format!("exit CLI stopped unsuccessfully: {status}").into());
    }
    Ok(())
}

fn write_exit_config(
    files: &tempfile::TempDir,
    name: &str,
    device_id: Uuid,
    service_id: Uuid,
    host: SocketAddr,
    device_certificate: &str,
    device_key: &str,
    viewer_certificate: &str,
    viewer_key: &str,
    server_ca_path: &str,
    origin: &str,
) -> Result<std::path::PathBuf, Box<dyn Error + Send + Sync>> {
    let path = files.path().join(name);
    let config = format!(
        r#"
device_id = "{device_id}"
relay_url = "wss://localhost:{}/tunnel/v1/tunnel/control"

[credentials]
client_certificate = "{device_certificate}"
private_key = "{device_key}"
server_ca = "{server_ca_path}"

[connection]
device_auth = "key-proof"
tls_client_certificate = "{viewer_certificate}"
tls_client_key = "{viewer_key}"
attachment_ticket_header = "x-consumer-smoke-attachment"

[exports."{service_id}"]
kind = "http-forward"

[exports."{service_id}".proxy]
upstream = "{origin}"
"#,
        host.port(),
    );
    std::fs::write(&path, config)?;
    Ok(path)
}

async fn wait_for_owner(
    catalog: &dyn Catalog,
    tenant_id: Uuid,
    device_id: Uuid,
    expected_node: &str,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    timeout(DEADLINE, async {
        loop {
            if catalog
                .current_owner(tenant_id, device_id, Utc::now())
                .await?
                .is_some_and(|owner| owner.token.node_id == expected_node)
            {
                return Ok::<_, Box<dyn Error + Send + Sync>>(());
            }
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await??;
    Ok(())
}

async fn wait_for_no_owner(
    catalog: &dyn Catalog,
    tenant_id: Uuid,
    device_id: Uuid,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    timeout(DEADLINE, async {
        loop {
            if catalog
                .current_owner(tenant_id, device_id, Utc::now())
                .await?
                .is_none()
            {
                return Ok::<_, Box<dyn Error + Send + Sync>>(());
            }
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await??;
    Ok(())
}
