//! Owned loopback regression for the production peer-runtime entry points.
//!
//! This follows one forwarded request through `PeerRuntime::open_forwarded_http`,
//! the `tunnel-transport` client/server facade, `PeerRuntimeHandler` and
//! `PeerRuntime::accept_inbound`, then a synthetic owner callback. Both the
//! incoming request body and returned response body pass through the shared
//! `mesh_transport::h3_body` receive step. It checks the exact envelope and
//! payload at the far end and the returned payload at the caller. A separate
//! case drops a response after the owner callback has received the request,
//! then checks single dispatch, permit recovery, and a usable sibling stream.
//! The multi-carrier case blackholes the first HTTP/3 handshake and proves
//! approved HTTP/2 fallback before owner dispatch. These cases do not claim
//! production startup, Redis ownership, the public gateway, post-dispatch
//! carrier replay behavior, or performance gates.

use std::{
    collections::{BTreeMap, HashMap},
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use chrono::{Duration as ChronoDuration, Utc};
use http::StatusCode;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, SanType,
};
use tokio::{
    net::{TcpListener, UdpSocket},
    sync::{Notify, mpsc},
    task::JoinHandle,
    time::timeout,
};
use tokio_util::sync::CancellationToken;
use tunnel_catalog::{Catalog, MemoryCatalog, OwnerClaim, OwnerToken};
use tunnel_cluster::{
    envelope::{
        Destination, HealthRequest, InternalRequest, InternalRoute, PeerIdentity, RequestEnvelope,
    },
    membership::{
        MEMBERSHIP_SCHEMA_VERSION, MembershipCheckpoint, MembershipIssuer, MembershipPolicy,
        MembershipRecord, MembershipVerifier, PrivateEndpointPolicy, RELAY_PEER_ROLE, RelayKey,
        TrustedPublisherKey, VerifiedPeerBinding,
    },
    peer_frame::PeerRecordKind,
};
use tunnel_transport::{
    ApprovedPeerPins, PeerCarrier, PeerClient, PeerDestination, PeerServer, PeerTcpListener,
    PeerTransportError, PeerTransportLimits, RotatingPeerIdentity, StagedPeerIdentity,
    load_peer_client_config_from_pem, spki_sha256_from_der,
};

use crate::{
    PeerListenerState, PeerProbeState, PeerReadiness, PeerRouteTarget,
    peer_runtime::{
        ForwardHints, InboundPeerRequest, PeerAdmissionCancellationFuture, PeerBindingFuture,
        PeerBindingProvider, PeerOpenDiagnostic, PeerRuntime, PeerRuntimeError,
    },
    routing::{OwnerRoute, OwnerRouter, RelayIdentity},
};

const DEPLOYMENT: &str = "shared-forwarding-test";
const INCARNATION: &str = "shared-forwarding-incarnation";
const SOURCE_NODE: &str = "shared-forwarding-source";
const SOURCE_BOOT: &str = "shared-forwarding-source-boot";
const OWNER_NODE: &str = "shared-forwarding-owner";
const OWNER_BOOT: &str = "shared-forwarding-owner-boot";
const SERVER_NAME: &str = "localhost";

struct Leaf {
    certificate_pem: String,
    private_key_pem: String,
    der: Vec<u8>,
}

struct FixturePki {
    ca: Certificate,
    ca_key: KeyPair,
    ca_pem: String,
}

impl FixturePki {
    fn new() -> Self {
        let ca_key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).expect("fixture CA key");
        let mut params = CertificateParams::default();
        params
            .distinguished_name
            .push(DnType::CommonName, "shared forwarding fixture CA");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca = params.self_signed(&ca_key).expect("fixture CA certificate");
        Self {
            ca_pem: ca.pem(),
            ca,
            ca_key,
        }
    }

    fn issue_peer(&self, node_id: &str) -> Leaf {
        let key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).expect("fixture peer key");
        let mut params =
            CertificateParams::new(vec![SERVER_NAME.to_owned()]).expect("fixture peer params");
        params
            .distinguished_name
            .push(DnType::CommonName, format!("peer/{node_id}"));
        params.subject_alt_names.push(SanType::URI(
            format!("urn:agent-tunnel:peer:{node_id}")
                .try_into()
                .expect("fixture peer URI SAN"),
        ));
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        let issuer = rcgen::Issuer::from_ca_cert_der(self.ca.der(), &self.ca_key)
            .expect("fixture CA issuer");
        let certificate = params
            .signed_by(&key, &issuer)
            .expect("fixture peer certificate");
        Leaf {
            certificate_pem: certificate.pem(),
            private_key_pem: key.serialize_pem(),
            der: certificate.der().to_vec(),
        }
    }

    fn chain(&self, leaf: &Leaf) -> String {
        format!("{}{}", leaf.certificate_pem, self.ca_pem)
    }
}

#[derive(Default)]
struct HoldAdmission {
    armed: AtomicBool,
    checked: Notify,
    resume: Notify,
}

struct StaticBindings {
    hold: HoldAdmission,
    bindings: Arc<HashMap<(String, String), VerifiedPeerBinding>>,
}

impl StaticBindings {
    fn new(bindings: [VerifiedPeerBinding; 2]) -> Self {
        let values = bindings
            .into_iter()
            .map(|binding| {
                (
                    (binding.node_id().to_owned(), binding.boot_id().to_owned()),
                    binding,
                )
            })
            .collect();
        Self {
            bindings: Arc::new(values),
            hold: HoldAdmission::default(),
        }
    }
}

impl PeerBindingProvider for StaticBindings {
    fn admission_cancellation<'a>(
        &'a self,
        node_id: &'a str,
        _boot: &'a str,
        _pin: &'a str,
        _now: chrono::DateTime<Utc>,
    ) -> PeerAdmissionCancellationFuture<'a> {
        Box::pin(async move {
            if node_id == OWNER_NODE && self.hold.armed.swap(false, Ordering::Relaxed) {
                self.hold.checked.notify_one();
                self.hold.resume.notified().await;
            }
            Ok(None)
        })
    }

    fn binding<'a>(
        &'a self,
        node_id: &'a str,
        boot_id: &'a str,
        _now: chrono::DateTime<Utc>,
    ) -> PeerBindingFuture<'a> {
        let binding = self
            .bindings
            .get(&(node_id.to_owned(), boot_id.to_owned()))
            .cloned();
        Box::pin(async move { binding.ok_or(PeerRuntimeError::PeerIdentityMismatch) })
    }
}

fn signed_bindings(
    source: &Leaf,
    owner: &Leaf,
    owner_address: SocketAddr,
) -> [VerifiedPeerBinding; 2] {
    let now = Utc::now();
    let expires_at = now + ChronoDuration::seconds(30);
    let policy = MembershipPolicy::new(
        DEPLOYMENT,
        INCARNATION,
        PrivateEndpointPolicy::allowlisted(["127.0.0.1"], [SERVER_NAME], [owner_address.port()])
            .expect("fixture endpoint policy"),
    )
    .expect("fixture membership policy");
    let (issuer, _) = MembershipIssuer::generate("shared-forwarding-publisher")
        .expect("fixture membership issuer");
    let trusted = TrustedPublisherKey::new(
        "shared-forwarding-publisher",
        issuer.public_key().expect("fixture publisher key"),
    )
    .expect("fixture trusted publisher");
    let mut verifier = MembershipVerifier::new(policy, [trusted]).expect("fixture verifier");
    let checkpoint = issuer
        .sign_checkpoint_bytes(MembershipCheckpoint {
            schema_version: MEMBERSHIP_SCHEMA_VERSION,
            deployment_id: DEPLOYMENT.to_owned(),
            deployment_incarnation: INCARNATION.to_owned(),
            checkpoint_version: 1,
            nonce: "shared-forwarding-checkpoint".to_owned(),
            minimum_versions: BTreeMap::from([
                (SOURCE_NODE.to_owned(), 1),
                (OWNER_NODE.to_owned(), 1),
            ]),
            issued_at: now - ChronoDuration::seconds(1),
            not_before: now - ChronoDuration::seconds(1),
            expires_at,
        })
        .expect("fixture signed checkpoint");
    verifier
        .verify_checkpoint(&checkpoint, "shared-forwarding-checkpoint", now)
        .expect("fixture checkpoint verification");

    let mut make_binding = |node_id: &str, boot_id: &str, leaf: &Leaf| {
        let spki = spki_sha256_from_der(&leaf.der)
            .expect("fixture peer SPKI")
            .to_hex();
        let signed = issuer
            .sign_membership_bytes(MembershipRecord {
                schema_version: MEMBERSHIP_SCHEMA_VERSION,
                deployment_id: DEPLOYMENT.to_owned(),
                deployment_incarnation: INCARNATION.to_owned(),
                node_id: node_id.to_owned(),
                record_version: 1,
                roles: vec![RELAY_PEER_ROLE.to_owned()],
                peer_endpoint: owner_address.to_string(),
                server_name: SERVER_NAME.to_owned(),
                keys: vec![RelayKey {
                    key_id: format!("{node_id}-key"),
                    spki_sha256: spki.clone(),
                    not_before: now - ChronoDuration::seconds(1),
                    expires_at,
                    revoked: false,
                }],
                issued_at: now - ChronoDuration::seconds(1),
                not_before: now - ChronoDuration::seconds(1),
                expires_at,
            })
            .expect("fixture signed membership");
        verifier
            .verify_membership(&signed, now)
            .expect("fixture membership verification")
            .bind_peer(node_id, boot_id, &spki, now)
            .expect("fixture peer binding")
    };

    [
        make_binding(SOURCE_NODE, SOURCE_BOOT, source),
        make_binding(OWNER_NODE, OWNER_BOOT, owner),
    ]
}

fn owner_router(node_id: &str, boot_id: &str) -> Arc<OwnerRouter<dyn Catalog>> {
    let catalog: Arc<dyn Catalog> = Arc::new(MemoryCatalog::new());
    let identity = RelayIdentity::new(INCARNATION, node_id, boot_id).expect("fixture identity");
    Arc::new(OwnerRouter::new(catalog, identity).expect("fixture owner router"))
}

struct SeenForward {
    envelope: RequestEnvelope,
    path: String,
    body: Vec<u8>,
}

#[tokio::test]
async fn forwarded_http_round_trip_crosses_peer_runtime_and_transport_facades() {
    round_trip(Scenario::Normal).await;
}

#[tokio::test]
async fn local_link_retirement_before_dispatch_preserves_the_proven_route() {
    timeout(
        Duration::from_secs(12),
        round_trip(Scenario::ReplaceBeforeDispatch),
    )
    .await
    .expect("replacement deadline");
}

#[tokio::test]
async fn forwarded_http_response_loss_after_owner_receives_request_is_not_retried() {
    round_trip(Scenario::LoseResponse).await;
}

#[tokio::test]
async fn forwarded_http_uses_approved_http2_after_http3_handshake_blackhole() {
    timeout(
        Duration::from_secs(12),
        round_trip(Scenario::BlackholeHttp3),
    )
    .await
    .expect("carrier fallback deadline");
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Scenario {
    Normal,
    ReplaceBeforeDispatch,
    LoseResponse,
    BlackholeHttp3,
}

async fn round_trip(scenario: Scenario) {
    let replace = scenario == Scenario::ReplaceBeforeDispatch;
    let lose_first_response = scenario == Scenario::LoseResponse;
    let blackhole_http3 = scenario == Scenario::BlackholeHttp3;
    let pki = FixturePki::new();
    let source_leaf = pki.issue_peer(SOURCE_NODE);
    let owner_leaf = pki.issue_peer(OWNER_NODE);
    let source_chain = pki.chain(&source_leaf);
    let owner_chain = pki.chain(&owner_leaf);
    let limits = PeerTransportLimits {
        max_streams_per_connection: if replace || lose_first_response { 1 } else { 4 },
        handshake_timeout: if blackhole_http3 {
            Duration::from_millis(250)
        } else {
            Duration::from_secs(2)
        },
        stream_timeout: Duration::from_secs(2),
        idle_timeout: Duration::from_secs(2),
        drain_timeout: Duration::from_secs(1),
        ..PeerTransportLimits::default()
    };

    let owner_identity = RotatingPeerIdentity::from_pem(
        owner_chain.as_bytes(),
        owner_leaf.private_key_pem.as_bytes(),
        pki.ca_pem.as_bytes(),
    )
    .expect("fixture owner identity");
    let (fallback_listener, blackholed_udp) = if blackhole_http3 {
        let (tcp, udp) = fallback_sockets().await;
        (Some(tcp), Some(udp))
    } else {
        (None, None)
    };
    let fallback_address = fallback_listener
        .as_ref()
        .map(|tcp| tcp.local_addr().unwrap());
    let mut server_config = owner_identity
        .quinn_server_config(pki.ca_pem.as_bytes())
        .expect("fixture server mTLS config");
    limits
        .apply_to_server_config(&mut server_config)
        .expect("fixture server limits");
    let server_endpoint = quinn::Endpoint::server(server_config, ([127, 0, 0, 1], 0).into())
        .expect("fixture server endpoint");
    let owner_address = fallback_address
        .unwrap_or_else(|| server_endpoint.local_addr().expect("fixture owner address"));

    let mut source_endpoint =
        quinn::Endpoint::client(([127, 0, 0, 1], 0).into()).expect("fixture source endpoint");
    let stage = || {
        StagedPeerIdentity::from_pem(
            source_chain.as_bytes(),
            source_leaf.private_key_pem.as_bytes(),
            pki.ca_pem.as_bytes(),
        )
        .unwrap()
    };
    let identity = RotatingPeerIdentity::new(stage());
    let mut source_config = if replace || blackhole_http3 {
        identity.quinn_client_config(pki.ca_pem.as_bytes()).unwrap()
    } else {
        load_peer_client_config_from_pem(
            source_chain.as_bytes(),
            source_leaf.private_key_pem.as_bytes(),
            pki.ca_pem.as_bytes(),
        )
        .expect("fixture source mTLS config")
    };
    limits
        .apply_to_client_config(&mut source_config)
        .expect("fixture source limits");
    source_endpoint.set_default_client_config(source_config);

    let mut owner_endpoint =
        quinn::Endpoint::client(([127, 0, 0, 1], 0).into()).expect("fixture owner client endpoint");
    let mut owner_config = load_peer_client_config_from_pem(
        owner_chain.as_bytes(),
        owner_leaf.private_key_pem.as_bytes(),
        pki.ca_pem.as_bytes(),
    )
    .expect("fixture owner client mTLS config");
    limits
        .apply_to_client_config(&mut owner_config)
        .expect("fixture owner client limits");
    owner_endpoint.set_default_client_config(owner_config);

    let [source_binding, owner_binding] = signed_bindings(&source_leaf, &owner_leaf, owner_address);
    let bindings = Arc::new(StaticBindings::new([
        source_binding.clone(),
        owner_binding.clone(),
    ]));
    let mut source_client = PeerClient::new(
        source_endpoint,
        ApprovedPeerPins::new([spki_sha256_from_der(&owner_leaf.der).expect("fixture owner pin")])
            .expect("fixture source pins"),
        limits.clone(),
    )
    .expect("fixture source peer client");
    if replace || blackhole_http3 {
        source_client = source_client.with_local_identity(identity.clone());
    }
    if blackhole_http3 {
        source_client = source_client
            .with_carriers(
                &[PeerCarrier::Http3, PeerCarrier::Http2],
                identity
                    .tcp_client_config(pki.ca_pem.as_bytes())
                    .expect("fixture source TCP mTLS config"),
            )
            .expect("fixture approved HTTP/3 and HTTP/2 carriers");
    }
    let owner_client = PeerClient::new(
        owner_endpoint,
        ApprovedPeerPins::new(
            [spki_sha256_from_der(&source_leaf.der).expect("fixture source pin")],
        )
        .expect("fixture owner pins"),
        limits.clone(),
    )
    .expect("fixture owner peer client");
    let source_runtime = Arc::new(PeerRuntime::new(
        source_client,
        owner_router(SOURCE_NODE, SOURCE_BOOT),
        bindings.clone(),
        SOURCE_NODE,
        SOURCE_BOOT,
    ));
    let readiness = Arc::new(PeerReadiness::new(1).unwrap());
    let target = PeerRouteTarget::from_verified_binding(&owner_binding);
    let source_runtime = if replace {
        readiness.set_listener_state(PeerListenerState::Bound);
        readiness.set_available_capacity(1).await;
        Arc::new(source_runtime.watching(readiness.clone()))
    } else {
        source_runtime
    };
    let owner_runtime = Arc::new(PeerRuntime::new(
        owner_client,
        owner_router(OWNER_NODE, OWNER_BOOT),
        bindings.clone(),
        OWNER_NODE,
        OWNER_BOOT,
    ));
    let owner_runtime = if replace {
        // The probe handler admits only identities on a signed route.
        let peer = PeerRouteTarget::from_verified_binding(&source_binding);
        let table = Arc::new(PeerReadiness::new(1).unwrap());
        table.set_listener_state(PeerListenerState::Bound);
        table.set_available_capacity(1).await;
        table.replace_required_routes([peer.clone()]).await.unwrap();
        table
            .record_probe(&peer, PeerProbeState::Reachable)
            .await
            .unwrap();
        Arc::new(owner_runtime.watching(table))
    } else {
        owner_runtime
    };

    let owner_token = OwnerToken {
        deployment_incarnation: INCARNATION.to_owned(),
        tenant_id: uuid::Uuid::from_u128(0x3710_0000_0000_0000_0000_0000_0000_0001),
        device_id: uuid::Uuid::from_u128(0x3710_0000_0000_0000_0000_0000_0000_0002),
        node_id: OWNER_NODE.to_owned(),
        boot_id: OWNER_BOOT.to_owned(),
        session_id: "shared-forwarding-session".to_owned(),
        epoch: 7,
    };
    let route = OwnerRoute::Remote {
        owner: OwnerClaim {
            token: owner_token.clone(),
            lease_expires_at: Utc::now() + ChronoDuration::seconds(30),
        },
        peer: Some(owner_binding),
    };
    let envelope = RequestEnvelope::new(
        InternalRoute::Health,
        "shared-forwarding-request",
        PeerIdentity::new(SOURCE_NODE, SOURCE_BOOT),
        Destination::new(
            owner_token,
            uuid::Uuid::from_u128(0x3710_0000_0000_0000_0000_0000_0000_0003),
        ),
        2_000,
        Some(2_000),
        InternalRequest::Health(HealthRequest {
            check_id: "shared-forwarding-check".to_owned(),
        }),
    );
    let payload = b"synthetic forwarded body";
    let (seen_tx, mut seen_rx) = mpsc::channel::<SeenForward>(1);
    let forwarded = Arc::new(AtomicUsize::new(0));
    let handler_calls = forwarded.clone();
    let release_lost_response = Arc::new(Notify::new());
    let handler_release_lost_response = release_lost_response.clone();
    let owner_handler = owner_runtime.server_handler(move |request: InboundPeerRequest| {
        handler_calls.fetch_add(1, Ordering::SeqCst);
        let seen_tx = seen_tx.clone();
        let release_lost_response = handler_release_lost_response.clone();
        let lose_response = lose_first_response;
        async move {
            let envelope = request.envelope().clone();
            let path = request.request().uri().path().to_owned();
            let (mut send, mut recv) = request.split();
            let record = recv.recv_message().await?.ok_or(PeerRuntimeError::Closed)?;
            let lose_this_response =
                lose_response && envelope.request_id == "shared-forwarding-request";
            if record.kind() != PeerRecordKind::ConsumerChunk
                || recv.recv_message().await?.is_some()
            {
                return Err(PeerRuntimeError::Closed);
            }
            let body = record.body().to_vec();
            seen_tx
                .send(SeenForward {
                    envelope,
                    path,
                    body: body.clone(),
                })
                .await
                .map_err(|_| PeerRuntimeError::Closed)?;
            if lose_this_response {
                // The owner has consumed the request. Keep the real H3 stream
                // open until the test releases this gate, then lose the
                // response by cancelling this stream without an admission
                // head or a connection-level failure.
                release_lost_response.notified().await;
                send.cancel();
                return Ok(());
            }
            send.respond(StatusCode::OK).await?;
            send.send_message(PeerRecordKind::ConsumerChunk, &body)
                .await?;
            send.finish().await
        }
    });
    let server = PeerServer::new(
        server_endpoint,
        ApprovedPeerPins::new([
            spki_sha256_from_der(&source_leaf.der).expect("fixture server source pin")
        ])
        .expect("fixture server pins"),
        limits,
        PeerRuntime::server_policy(),
        owner_handler,
    )
    .expect("fixture peer server");
    let server = if let Some(listener) = fallback_listener {
        let tcp = PeerTcpListener::new(
            listener,
            owner_identity
                .tcp_server_config(pki.ca_pem.as_bytes())
                .expect("fixture owner TCP mTLS config"),
            &[PeerCarrier::Http2],
        );
        server.with_tcp(tcp)
    } else {
        server
    };
    let server_cancel = CancellationToken::new();
    let server_task: JoinHandle<Result<(), PeerTransportError>> =
        tokio::spawn(server.serve(server_cancel.clone()));

    if replace {
        // Prove the first link and pause one open on its final local
        // membership check, after checkout and before any dispatch.
        source_runtime
            .refresh_required_routes(vec![target.clone()])
            .await
            .unwrap();
        assert!(source_runtime.is_ready());
        bindings.hold.armed.store(true, Ordering::Relaxed);
        let first = source_runtime.open(&route, envelope.clone());
        tokio::pin!(first);
        tokio::select! {
            _ = &mut first => panic!("open bypassed admission"),
            () = bindings.hold.checked.notified() => {}
        }
        // Hold the only local stream permit. Poll a health check through
        // checkout on the single-threaded runtime, then use a second pool
        // query as a barrier before polling it into the permit wait.
        let destination =
            PeerDestination::new(owner_address, target.server_name()).with_peer_id(OWNER_NODE);
        let old = source_runtime
            .client
            .connect(destination.clone())
            .await
            .unwrap();
        let held = old
            .open(
                http::Request::get(format!(
                    "https://{}{}",
                    target.server_name(),
                    super::types::HEALTH_PATH
                ))
                .body(())
                .unwrap(),
            )
            .await
            .unwrap();
        let probe = source_runtime.probe_route_with_deadline(&target, Duration::from_secs(2));
        tokio::pin!(probe);
        assert!(futures_util::poll!(&mut probe).is_pending());
        let stats = source_runtime
            .client
            .pool_stats_for(&destination)
            .await
            .unwrap();
        assert_eq!(stats.available_stream_permits, 0);
        assert!(futures_util::poll!(&mut probe).is_pending());
        // Republish the same valid credential at a new generation. This
        // forces pool retirement without changing the approved pins.
        identity.install(stage()).unwrap();
        source_runtime
            .refresh_required_routes(vec![target.clone()])
            .await
            .unwrap();
        assert!(source_runtime.is_ready());
        let successor = source_runtime.client.connect(destination).await.unwrap();
        assert_ne!(old.incarnation(), successor.incarnation());
        assert_eq!(
            probe
                .await
                .expect("undispatched probe must check the new link"),
            successor.peer_identity().spki_sha256().to_hex()
        );
        drop(held);
        bindings.hold.resume.notify_one();
        assert!(matches!(
            first.await,
            Err(PeerRuntimeError::Transport(PeerTransportError::GoAway))
        ));
        assert_eq!(forwarded.load(Ordering::SeqCst), 0);
        assert!(
            source_runtime.is_ready(),
            "local refusal withdrew the healthy successor"
        );
    }
    // Enter the same production forwarding facade for both carriers.
    let exchange = source_runtime
        .open_forwarded_http(
            &route,
            envelope.clone(),
            &PeerOpenDiagnostic::new(),
            ForwardHints::NONE,
            None,
        )
        .await
        .expect("production forwarded-open entry point");
    if blackhole_http3 {
        let mut packet = [0_u8; 2_048];
        timeout(
            Duration::from_secs(2),
            blackholed_udp
                .as_ref()
                .expect("fallback UDP blackhole")
                .recv_from(&mut packet),
        )
        .await
        .expect("blackholed HTTP/3 carrier packet deadline")
        .expect("blackholed HTTP/3 carrier packet");
        let stats = source_runtime
            .route_pool_stats(&route)
            .await
            .expect("fallback peer route pool stats");
        assert_eq!(stats.carrier, PeerCarrier::Http2);
        assert_eq!(
            source_runtime
                .peer_pool_stats()
                .await
                .pooled_connections
                .len(),
            1
        );
    }
    let (mut send, mut recv) = exchange.split();
    send.send_message(PeerRecordKind::ConsumerChunk, payload)
        .await
        .expect("send synthetic request record");
    send.finish().await.expect("finish synthetic request");

    if lose_first_response {
        let seen = seen_rx
            .recv()
            .await
            .expect("owner callback receives the dispatched request");
        assert_eq!(seen.envelope, envelope);
        assert_eq!(seen.path, "/internal/v1/health");
        assert_eq!(seen.body, payload);
        assert_eq!(forwarded.load(Ordering::SeqCst), 1);

        release_lost_response.notify_one();
        let error = recv
            .accept_response()
            .await
            .expect_err("a lost response after owner receive is an error to the caller");
        assert!(
            matches!(
                &error,
                PeerRuntimeError::Transport(PeerTransportError::H3(_)) | PeerRuntimeError::Closed
            ),
            "unexpected caller-facing response error: {error:?}"
        );
        assert_eq!(
            forwarded.load(Ordering::SeqCst),
            1,
            "the request with an uncertain response must not be dispatched again"
        );
        drop((send, recv));

        let stats = source_runtime
            .route_pool_stats(&route)
            .await
            .expect("the peer route keeps its pool stats");
        assert_eq!(stats.max_stream_permits, 1);
        assert_eq!(stats.available_stream_permits, 1);
        assert!(
            !stats.closed,
            "a lost request response must not close its peer connection"
        );

        let sibling_envelope = RequestEnvelope::new(
            InternalRoute::Health,
            "shared-forwarding-sibling-request",
            PeerIdentity::new(SOURCE_NODE, SOURCE_BOOT),
            Destination::new(
                route.owner_token().clone(),
                uuid::Uuid::from_u128(0x3710_0000_0000_0000_0000_0000_0000_0003),
            ),
            2_000,
            Some(2_000),
            InternalRequest::Health(HealthRequest {
                check_id: "shared-forwarding-sibling-check".to_owned(),
            }),
        );
        let sibling = source_runtime
            .open_forwarded_http(
                &route,
                sibling_envelope.clone(),
                &PeerOpenDiagnostic::new(),
                ForwardHints::NONE,
                None,
            )
            .await
            .expect("the sibling request reuses returned H3 capacity");
        let (mut sibling_send, mut sibling_recv) = sibling.split();
        sibling_send
            .send_message(PeerRecordKind::ConsumerChunk, b"sibling body")
            .await
            .expect("send sibling request record");
        sibling_send.finish().await.expect("finish sibling request");
        let sibling_response = sibling_recv
            .accept_response()
            .await
            .expect("sibling response head");
        assert_eq!(sibling_response.status(), StatusCode::OK);
        let sibling_record = sibling_recv
            .recv_message()
            .await
            .expect("sibling response record")
            .expect("sibling response is present");
        assert_eq!(sibling_record.kind(), PeerRecordKind::ConsumerChunk);
        assert_eq!(sibling_record.body(), b"sibling body");
        assert!(
            sibling_recv
                .recv_message()
                .await
                .expect("sibling response end")
                .is_none()
        );
        let sibling_seen = seen_rx
            .recv()
            .await
            .expect("owner callback receives the sibling request");
        assert_eq!(sibling_seen.envelope, sibling_envelope);
        assert_eq!(sibling_seen.body, b"sibling body");
        assert_eq!(forwarded.load(Ordering::SeqCst), 2);
        drop((sibling_send, sibling_recv));

        server_cancel.cancel();
        let server_result = server_task
            .await
            .expect("peer server join after lost response and sibling");
        assert!(
            server_result.is_ok(),
            "peer server result: {server_result:?}"
        );
        source_runtime
            .shutdown()
            .await
            .expect("source runtime shutdown");
        owner_runtime
            .shutdown()
            .await
            .expect("owner runtime shutdown");
        return;
    }

    let response = timeout(Duration::from_secs(3), recv.accept_response())
        .await
        .expect("forwarded response deadline")
        .expect("forwarded response head");
    assert_eq!(response.status(), StatusCode::OK);
    let response_record = recv
        .recv_message()
        .await
        .expect("forwarded response record")
        .expect("response record present");
    assert_eq!(response_record.kind(), PeerRecordKind::ConsumerChunk);
    assert_eq!(response_record.body(), payload);
    assert!(recv.recv_message().await.expect("response end").is_none());

    let seen = timeout(Duration::from_secs(3), seen_rx.recv())
        .await
        .expect("owner observation deadline")
        .expect("owner callback observation");
    assert_eq!(seen.envelope, envelope);
    assert_eq!(seen.path, "/internal/v1/health");
    assert_eq!(seen.body, payload);
    assert_eq!(forwarded.load(Ordering::SeqCst), 1);

    server_cancel.cancel();
    let server_result = timeout(Duration::from_secs(3), server_task)
        .await
        .expect("peer server shutdown deadline")
        .expect("peer server join");
    assert!(
        server_result.is_ok(),
        "peer server result: {server_result:?}"
    );
    source_runtime
        .shutdown()
        .await
        .expect("source runtime shutdown");
    owner_runtime
        .shutdown()
        .await
        .expect("owner runtime shutdown");
}

/// TCP and UDP allocate ephemeral ports independently. Keep both sockets
/// bound once a shared loopback port is available.
async fn fallback_sockets() -> (TcpListener, UdpSocket) {
    for _ in 0..16 {
        let tcp = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("HTTP/2 listener");
        match UdpSocket::bind(tcp.local_addr().unwrap()).await {
            Ok(udp) => return (tcp, udp),
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => continue,
            Err(e) => panic!("HTTP/3 blackhole: {e}"),
        }
    }
    panic!("could not reserve a common HTTP/2 and HTTP/3 port");
}

#[tokio::test]
async fn local_caller_handle_never_enters_a_forwarded_context() {
    let owner = OwnerToken {
        deployment_incarnation: INCARNATION.to_owned(),
        tenant_id: uuid::Uuid::from_u128(1),
        device_id: uuid::Uuid::from_u128(2),
        node_id: OWNER_NODE.to_owned(),
        boot_id: OWNER_BOOT.to_owned(),
        session_id: "local-caller-session".to_owned(),
        epoch: 7,
    };
    let portable = tunnel_catalog::VerifiedCallerContext::new(
        tunnel_catalog::CallerPrincipal::new(tunnel_catalog::CallerKind::User, "host", "caller")
            .unwrap(),
        None,
        Default::default(),
        Utc::now() + ChronoDuration::seconds(30),
    )
    .unwrap();
    assert!(super::forwarded_caller_context(portable.clone(), owner.clone()).is_ok());
    let (credentials, _) = tunnel_catalog::RequestCredentials::new("host", "relay").unwrap();
    let caller =
        tunnel_catalog::VerifiedCaller::new("caller", [], Utc::now() + ChronoDuration::seconds(30));
    credentials
        .dispatch(caller, |authorization| async move {
            let token = authorization.strip_prefix("Bearer ").unwrap();
            assert!(tunnel_catalog::is_request_credential(token));
            assert!(super::forwarded_caller_context(portable, owner).is_err());
        })
        .await
        .unwrap();
}
