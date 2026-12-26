//! T3 Connect on two relays of one cluster: a host is connected to one of
//! them, and requests for it arrive at either.

use std::{collections::BTreeMap, net::SocketAddr, sync::Arc, time::Duration};

use chrono::Utc;
use futures_util::{SinkExt, StreamExt};
use http::{Request, StatusCode, header};
use rcgen::{CertificateParams, ExtendedKeyUsagePurpose, KeyPair, SanType};
use serde_json::json;
use tokio_tungstenite::tungstenite::Message;
use tunnel_cluster::membership::{
    MEMBERSHIP_SCHEMA_VERSION, MembershipCheckpoint, MembershipIssuer, MembershipPolicy,
    MembershipRecord, MembershipVerifier, PrivateEndpointPolicy, RELAY_PEER_ROLE, RelayKey,
    TrustedPublisherKey, VerifiedPeerBinding,
};
use tunnel_exit_node::connector::Rejection;
use tunnel_public::Service;
use tunnel_relay::{
    PeerListenerConfig, PeerRuntime, PeerRuntimeError, RunningRelay, public,
    routing::{OwnerRouter, RelayIdentity},
};
use tunnel_transport::{
    ApprovedPeerPins, PeerClient, PeerTransportLimits, SharedPeerPins,
    load_peer_client_config_from_pem, load_peer_server_config_from_pem, spki_sha256_from_der,
};

use crate::{
    beside::{self, OWN_LISTENERS},
    links::{connector, hostname, link},
    support::{Deployment, ENVIRONMENT_ID, Host, INCARNATION, free_port, start_proxy},
};

const NODES: [&str; 2] = ["relay-a", "relay-b"];

struct Peer {
    chain: String,
    key: String,
    der: Vec<u8>,
    endpoint: quinn::Endpoint,
}

fn boot(node: &str) -> String {
    format!("{node}-boot")
}

/// Each relay's certificate and listener for the other, and their CA.
fn peers() -> (Vec<Peer>, String) {
    let new_key = || KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).expect("a key");
    let ca_key = new_key();
    let mut ca = CertificateParams::default();
    ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca = ca.self_signed(&ca_key).expect("a CA");
    let issuer = rcgen::Issuer::from_ca_cert_der(ca.der(), &ca_key).expect("an issuer");
    let peers = NODES.map(|node| {
        let key = new_key();
        let mut leaf = CertificateParams::new(vec!["localhost".to_owned()]).expect("a name");
        let uri = format!("urn:agent-tunnel:peer:{node}");
        leaf.subject_alt_names
            .push(SanType::URI(uri.try_into().expect("a URI")));
        leaf.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        let leaf = leaf.signed_by(&key, &issuer).expect("a certificate");
        let (chain, key) = (leaf.pem() + &ca.pem(), key.serialize_pem());
        let server =
            load_peer_server_config_from_pem(chain.as_bytes(), key.as_bytes(), ca.pem().as_bytes())
                .expect("peer TLS");
        let any = SocketAddr::from(([127, 0, 0, 1], 0));
        Peer {
            chain,
            key,
            der: leaf.der().to_vec(),
            endpoint: quinn::Endpoint::server(server, any).expect("a peer listener"),
        }
    });
    (peers.into(), ca.pem())
}

/// Signed membership of both relays.  It lasts for 60 seconds, the longest a
/// record may.
fn bindings(peers: &[Peer]) -> BTreeMap<String, VerifiedPeerBinding> {
    let address = |peer: &Peer| peer.endpoint.local_addr().expect("an address");
    let endpoints = PrivateEndpointPolicy::allowlisted(
        ["127.0.0.1"],
        ["localhost"],
        peers.iter().map(|peer| address(peer).port()),
    );
    let policy = MembershipPolicy::new("t3", INCARNATION, endpoints.expect("endpoints"));
    let (issuer, _) = MembershipIssuer::generate("publisher").expect("an issuer");
    let trusted = TrustedPublisherKey::new("publisher", issuer.public_key().expect("a key"));
    let mut verifier =
        MembershipVerifier::new(policy.expect("a policy"), [trusted.expect("a publisher")])
            .expect("a verifier");
    let now = Utc::now();
    let from = now - chrono::Duration::seconds(1);
    let until = from + chrono::Duration::seconds(60);
    let checkpoint = issuer
        .sign_checkpoint_bytes(MembershipCheckpoint {
            schema_version: MEMBERSHIP_SCHEMA_VERSION,
            deployment_id: "t3".to_owned(),
            deployment_incarnation: INCARNATION.to_owned(),
            checkpoint_version: 1,
            nonce: "t3-cluster-test-nonce".to_owned(),
            minimum_versions: NODES.map(|node| (node.to_owned(), 1)).into(),
            issued_at: from,
            not_before: from,
            expires_at: from + chrono::Duration::seconds(30),
        })
        .expect("a checkpoint");
    verifier
        .verify_checkpoint(&checkpoint, "t3-cluster-test-nonce", now)
        .expect("a valid checkpoint");
    NODES
        .iter()
        .zip(peers)
        .map(|(node, peer)| {
            let spki = spki_sha256_from_der(&peer.der).expect("a key").to_hex();
            let record = issuer
                .sign_membership_bytes(MembershipRecord {
                    schema_version: MEMBERSHIP_SCHEMA_VERSION,
                    deployment_id: "t3".to_owned(),
                    deployment_incarnation: INCARNATION.to_owned(),
                    node_id: (*node).to_owned(),
                    record_version: 1,
                    roles: vec![RELAY_PEER_ROLE.to_owned()],
                    peer_endpoint: address(peer).to_string(),
                    server_name: "localhost".to_owned(),
                    keys: vec![RelayKey {
                        key_id: format!("{node}-key"),
                        spki_sha256: spki.clone(),
                        not_before: from,
                        expires_at: until,
                        revoked: false,
                    }],
                    issued_at: from,
                    not_before: from,
                    expires_at: until,
                })
                .expect("a record");
            let binding = verifier
                .verify_membership(&record, now)
                .expect("a valid record")
                .bind_peer(node, &boot(node), &spki, now)
                .expect("a binding");
            ((*node).to_owned(), binding)
        })
        .collect()
}

/// Two relays that serve one deployment.
pub struct Pair {
    relays: Vec<(Service, RunningRelay)>,
    /// Where each serves T3 Connect.
    pub addresses: Vec<SocketAddr>,
}

impl Pair {
    /// Replace the deployment's relay.  Connections of its connectors go to
    /// both in turn.
    pub async fn start(deployment: &mut Deployment) -> Self {
        deployment.stop_relay().await;
        let (peers, ca) = peers();
        let bindings = Arc::new(bindings(&peers));
        let mut pair = Self {
            relays: Vec::new(),
            addresses: Vec::new(),
        };
        for (index, node) in NODES.into_iter().enumerate() {
            let (peer, other) = (&peers[index], &peers[1 - index]);
            let mut config = deployment.config.clone();
            node.clone_into(&mut config.node_id);
            config.boot_id = boot(node);
            if index > 0 {
                let bind = &mut config.public.as_mut().expect("the table").bind;
                bind.set_port(free_port());
            }
            let (catalog, store) = deployment.shared().await;
            let mut client = quinn::Endpoint::client(SocketAddr::from(([127, 0, 0, 1], 0)))
                .expect("a peer client");
            client.set_default_client_config(
                load_peer_client_config_from_pem(
                    peer.chain.as_bytes(),
                    peer.key.as_bytes(),
                    ca.as_bytes(),
                )
                .expect("peer TLS"),
            );
            let pins = ApprovedPeerPins::new([spki_sha256_from_der(&other.der).expect("a key")])
                .expect("pins");
            let limits = PeerTransportLimits::default();
            let known = bindings.clone();
            let runtime = PeerRuntime::new(
                PeerClient::new(client, pins.clone(), limits.clone()).expect("a client"),
                Arc::new(
                    OwnerRouter::new(
                        catalog.clone(),
                        RelayIdentity::new(INCARNATION, node, boot(node)).expect("an identity"),
                    )
                    .expect("a router"),
                ),
                Arc::new(move |node: &str, _boot: &str, _now| {
                    let binding = known.get(node).cloned();
                    async move {
                        binding.ok_or_else(|| PeerRuntimeError::Membership("unknown".to_owned()))
                    }
                }),
                node,
                boot(node),
            );
            let mut start = beside::listeners(&config);
            start.options.public_edge =
                Some(public::public_edge(&config).expect("the public edge"));
            let relay = config
                .start_with_peer(
                    start.options,
                    catalog.clone(),
                    beside::bind().await,
                    beside::bind().await,
                    start.consumer,
                    start.devices,
                    PeerListenerConfig {
                        endpoint: peer.endpoint.clone(),
                        tcp: None,
                        pins: SharedPeerPins::new(pins).expect("pins"),
                        limits,
                    },
                    Arc::new(runtime),
                )
                .await
                .expect("relay");
            let service = public::start_with_store(&config, &relay, catalog, store)
                .await
                .expect("T3 Connect");
            pair.addresses.push(service.address());
            pair.relays.push((service, relay));
        }
        deployment.proxy = start_proxy(pair.addresses.iter().map(SocketAddr::port).collect()).await;
        pair
    }

    pub async fn stop(self) {
        for (service, relay) in self.relays {
            service.shutdown().await;
            relay.shutdown().await.expect("relay stops");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_host_on_one_relay_is_reached_through_another() {
    let mut deployment = Deployment::direct(OWN_LISTENERS).await;
    deployment.add("home", "").await;
    let pair = Pair::start(&mut deployment).await;
    deployment.until_status("home", StatusCode::OK).await;

    let home = deployment.tenant("home");
    let session = home.session("ann").await;
    let host = Host::start(&home.relay_url).await;
    let linked = link(&home, &session, &host).await;
    let name = hostname(&linked);
    let mut running = connector(&home, &linked);
    running.ready().await;

    // One of the two is not where the host is connected.
    let body = "x".repeat(3 * 1024 * 1024);
    for address in &pair.addresses {
        let request = |request: http::request::Builder| request.header(header::HOST, &name);
        let seen = request(Request::get("/seen?q=1"));
        let seen = deployment.send_to(*address, &name, seen, "").await.ok();
        assert_eq!(seen["uri"], "/seen?q=1");
        let large = request(Request::post("/large"));
        let large = deployment.send_to(*address, &name, large, &body).await;
        assert_eq!(large.status, StatusCode::OK);
        assert!(large.body == body.as_bytes(), "{} bytes", large.body.len());
    }
    let mut sockets = Vec::new();
    for address in &pair.addresses {
        let stream = deployment.dial_at(*address, &name).await;
        let (mut socket, _) = tokio_tungstenite::client_async(format!("wss://{name}/ws"), stream)
            .await
            .expect("WebSocket");
        for size in [1, 300_000] {
            let message = Message::binary(vec![7_u8; size]);
            socket.send(message.clone()).await.expect("send");
            let back = tokio::time::timeout(Duration::from_secs(10), socket.next()).await;
            assert_eq!(
                back.expect("in time").expect("open").expect("frame"),
                message
            );
        }
        sockets.push(socket);
    }

    // Unlinking at one relay ends what is open through both.
    let path = format!("/v1/client/environment-links/{ENVIRONMENT_ID}");
    home.api("DELETE", &path, &session, json!({})).await.ok();
    for mut socket in sockets {
        let ended = tokio::time::timeout(Duration::from_secs(20), socket.next())
            .await
            .expect("the socket ends");
        assert!(!matches!(ended, Some(Ok(Message::Binary(_)))), "{ended:?}");
    }
    for address in &pair.addresses {
        let request = Request::get("/seen").header(header::HOST, &name);
        let gone = deployment.send_to(*address, &name, request, "").await;
        assert_eq!(gone.status, StatusCode::SERVICE_UNAVAILABLE);
    }
    running.rejected(Rejection::DeviceRevoked).await;
    running.stop().await;
    host.stop();
    pair.stop().await;
    deployment.stop().await;
}
