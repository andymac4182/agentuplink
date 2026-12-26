//! T3 Connect on two relays of one cluster: a host is connected to one of
//! them, and requests for it arrive at either.

use std::{collections::BTreeMap, net::SocketAddr, sync::Arc, time::Duration};

use bytes::Bytes;
use chrono::Utc;
use futures_util::{SinkExt, StreamExt};
use http::{Request, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use rcgen::{CertificateParams, ExtendedKeyUsagePurpose, KeyPair, SanType};
use serde_json::json;
use tokio::io::AsyncWriteExt;
use tokio_tungstenite::tungstenite::Message;
use tunnel_cluster::membership::{
    MEMBERSHIP_SCHEMA_VERSION, MembershipCheckpoint, MembershipIssuer, MembershipPolicy,
    MembershipRecord, MembershipVerifier, PrivateEndpointPolicy, RELAY_PEER_ROLE, RelayKey,
    TrustedPublisherKey, VerifiedPeerBinding,
};
use tunnel_exit_node::connector::Rejection;
use tunnel_public::Service;
use tunnel_relay::{
    HttpForwardExport, HttpForwardExports, PeerListenerConfig, PeerRuntime, PeerRuntimeError,
    RunningRelay, public,
    routing::{OwnerRouter, RelayIdentity},
};
use tunnel_transport::{
    ApprovedPeerPins, PeerClient, PeerTransportLimits, SharedPeerPins,
    load_peer_client_config_from_pem, load_peer_server_config_from_pem, spki_sha256_from_der,
};

use crate::{
    beside::{self, OWN_LISTENERS},
    links::{connector, hostname, link},
    support::{
        Deployment, ENVIRONMENT_ID, Host, INCARNATION, by_byte_streams, free_port, start_proxy,
    },
};

pub const NODES: [&str; 2] = ["relay-a", "relay-b"];

struct Peer {
    chain: String,
    key: String,
    der: Vec<u8>,
    endpoint: quinn::Endpoint,
}

pub fn boot(node: &str) -> String {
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
        Self::mixed(deployment, None).await
    }

    /// The same, with one relay that refuses what others send it for the HTTP
    /// proxy, as one from before it does.
    async fn mixed(deployment: &mut Deployment, older: Option<usize>) -> Self {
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
            let mut edge = public::public_edge(&config).expect("the public edge");
            if older == Some(index) {
                let (id, profile, bridge) = tunnel_public::edge_profile().expect("a profile");
                let export = HttpForwardExport::new(Arc::new(profile), bridge);
                let exports = HttpForwardExports::new().with_profile(id, export);
                edge.exports = exports.expect("one profile");
            }
            start.options.public_edge = Some(edge);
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
    for address in &pair.addresses {
        assert_eq!(
            is_proxied(&deployment, *address, &name).await,
            !by_byte_streams()
        );
    }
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

/// Whether requests go through the HTTP proxy when they arrive at `address`.
async fn is_proxied(deployment: &Deployment, address: SocketAddr, name: &str) -> bool {
    let request = Request::get("/seen")
        .header(header::HOST, name)
        .header("connection", "upgrade")
        .header("upgrade", "a-protocol");
    let seen = deployment.send_to(address, name, request, "").await.ok();
    seen["headers"]["upgrade"].is_null()
}

/// While a cluster is updated, one relay of it knows the proxy and the other
/// does not.  Whichever a host is connected to and a request arrives at, the
/// request is answered.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_relay_from_before_the_proxy_gets_byte_streams() {
    let mut deployment = Deployment::direct(OWN_LISTENERS).await;
    deployment.add("home", "").await;
    let [new, old] = [0, 1];
    let pair = Pair::mixed(&mut deployment, Some(old)).await;
    // An older relay never says that it knows the proxy.
    let (_, store) = deployment.shared().await;
    let said = store.key(
        "http-proxy-relay",
        &[&format!("{}/{}", NODES[old], boot(NODES[old]))],
    );
    let silent = tokio::spawn(async move {
        loop {
            let mut forget = tunnel_public::store::Batch::default();
            forget.delete(&said);
            store.commit(forget).await.expect("Redis");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    });
    deployment.until_status("home", StatusCode::OK).await;

    let home = deployment.tenant("home");
    let session = home.session("ann").await;
    let host = Host::start(&home.relay_url).await;
    let linked = link(&home, &session, &host).await;
    let name = hostname(&linked);
    let body = "x".repeat(1024 * 1024);
    // It moves between them, as it does while they restart one by one.
    for at in [old, new, old] {
        deployment.proxy = start_proxy(vec![pair.addresses[at].port()]).await;
        let home = deployment.tenant("home");
        let running = connector(&home, &linked);
        running.ready().await;
        // The relay that a host has left may look for it there for five
        // seconds more, on either path.
        let found = async {
            for address in &pair.addresses {
                loop {
                    let seen = Request::get("/seen").header(header::HOST, &name);
                    let seen = deployment.send_to(*address, &name, seen, "").await;
                    if seen.status == StatusCode::OK {
                        break;
                    }
                    assert_eq!(seen.status, StatusCode::SERVICE_UNAVAILABLE);
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(7), found)
            .await
            .expect("both relays find the host");
        assert_eq!(
            is_proxied(&deployment, pair.addresses[new], &name).await,
            at == new && !by_byte_streams(),
        );
        for address in &pair.addresses {
            let large = Request::post("/large").header(header::HOST, &name);
            let large = deployment.send_to(*address, &name, large, &body).await;
            assert_eq!(
                large.status,
                StatusCode::OK,
                "{at} {address}: {}",
                large.text()
            );
            assert!(large.body == body.as_bytes(), "{} bytes", large.body.len());
            let stream = deployment.dial_at(*address, &name).await;
            let (mut socket, _) =
                tokio_tungstenite::client_async(format!("wss://{name}/ws"), stream)
                    .await
                    .expect("WebSocket");
            let message = Message::text("hello");
            socket.send(message.clone()).await.expect("send");
            let back = tokio::time::timeout(Duration::from_secs(10), socket.next()).await;
            assert_eq!(
                back.expect("in time").expect("open").expect("frame"),
                message
            );
        }
        running.stop().await;
    }
    silent.abort();
    host.stop();
    pair.stop().await;
    deployment.stop().await;
}

/// The other relay is heard to know the proxy just after a request was told
/// that it does not.  The request keeps to the byte stream that it was told,
/// upgrade and all, and only the next one goes through the proxy.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_request_keeps_to_the_path_that_it_was_told_first() {
    if by_byte_streams() {
        return;
    }
    let mut deployment = Deployment::direct(OWN_LISTENERS).await;
    deployment.add("home", "").await;
    let pair = Pair::start(&mut deployment).await;
    let [asked, owner] = [0, 1];
    // Said when it started, and again only after 20 seconds.
    let (_, store) = deployment.shared().await;
    let said = store.key(
        "http-proxy-relay",
        &[&format!("{}/{}", NODES[owner], boot(NODES[owner]))],
    );
    let mut forget = tunnel_public::store::Batch::default();
    forget.delete(&said);
    store.commit(forget).await.expect("Redis");
    deployment.proxy = start_proxy(vec![pair.addresses[owner].port()]).await;
    deployment.until_status("home", StatusCode::OK).await;
    let home = deployment.tenant("home");
    let session = home.session("ann").await;
    let host = Host::start(&home.relay_url).await;
    let linked = link(&home, &session, &host).await;
    let name = hostname(&linked);
    let running = connector(&home, &linked);
    running.ready().await;

    let mut redis = deployment.plain_redis().await;
    let mut commands = deployment.watch_redis(&said).await;
    let key = said.clone();
    let answers = tokio::spawn(async move {
        let mut reads = 0;
        while let Some(line) = commands.recv().await {
            if line.contains("\"GET\"") {
                reads += 1;
                if reads == 1 {
                    // The answer to this one is on its way already.
                    let say = format!("SET {key} 1 EX 60\r\n");
                    redis.write_all(say.as_bytes()).await.expect("said");
                }
            } else if line.contains("\"done\"") {
                break;
            }
        }
        reads
    });
    let stream = deployment.dial_at(pair.addresses[asked], &name).await;
    let (mut socket, _) = tokio_tungstenite::client_async(format!("wss://{name}/ws"), stream)
        .await
        .expect("WebSocket");
    let message = Message::text("hello");
    socket.send(message.clone()).await.expect("send");
    let back = tokio::time::timeout(Duration::from_secs(10), socket.next()).await;
    let back = back.expect("in time").expect("open").expect("frame");
    assert_eq!(back, message);
    let mut redis = deployment.plain_redis().await;
    let done = format!("ECHO \"done\"\r\nEXISTS {said} \"done\"\r\n");
    redis.write_all(done.as_bytes()).await.expect("done");
    let reads = tokio::time::timeout(Duration::from_secs(5), answers).await;
    assert_eq!(reads.expect("in time").expect("a count"), 1, "asked twice");
    assert!(is_proxied(&deployment, pair.addresses[asked], &name).await);

    running.stop().await;
    host.stop();
    pair.stop().await;
    deployment.stop().await;
}

/// Bytes that no compression makes smaller, and in which a wrong place shows.
fn noise(mut seed: u64, length: usize) -> Bytes {
    let words = std::iter::from_fn(|| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        Some(seed.to_le_bytes())
    });
    words.take(length / 8).flatten().collect()
}

/// Have `body` sent back, and read nothing of it after the head for `pause`.
async fn sent_back(
    deployment: &Deployment,
    address: SocketAddr,
    name: &str,
    body: Bytes,
    pause: Duration,
) {
    let stream = TokioIo::new(deployment.dial_at(address, name).await);
    let (mut sender, connection) = hyper::client::conn::http1::handshake(stream)
        .await
        .expect("HTTP");
    let driver = tokio::spawn(connection);
    let request = Request::post("/large").header(header::HOST, name);
    let request = request.body(Full::new(body.clone())).expect("a request");
    let answer = sender.send_request(request).await.expect("an answer");
    assert_eq!(answer.status(), StatusCode::OK);
    tokio::time::sleep(pause).await;
    let back = answer.into_body().collect().await.expect("the whole body");
    assert!(back.to_bytes() == body, "other bytes came back");
    driver.abort();
}

/// Six readers of each relay stop in the middle, and what goes on beside them
/// is neither held up nor mixed up.
async fn others_pass_paused_readers(deployment: &Deployment, addresses: &[SocketAddr], name: &str) {
    const MIB: usize = 1024 * 1024;
    let pause = Duration::from_secs(4);
    let paused = addresses.iter().enumerate().flat_map(|(at, address)| {
        (1..=6).map(move |seed| (*address, noise(at as u64 * 100 + seed, 6 * MIB)))
    });
    let paused = futures_util::future::join_all(
        paused.map(|(address, body)| sent_back(deployment, address, name, body, pause)),
    );
    let beside = async {
        tokio::time::sleep(Duration::from_millis(1_500)).await;
        for address in addresses {
            let started = std::time::Instant::now();
            let small = (0..20).map(|_| async {
                let request = Request::get("/seen").header(header::HOST, name);
                let seen = deployment.send_to(*address, name, request, "").await;
                assert_eq!(seen.status, StatusCode::OK);
            });
            let large = sent_back(
                deployment,
                *address,
                name,
                noise(7, 8 * MIB),
                Duration::ZERO,
            );
            let small = async {
                futures_util::future::join_all(small).await;
                started.elapsed()
            };
            let ((), small) = tokio::join!(large, small);
            println!(
                "beside paused readers: 20 small in {small:?}, 8 MiB there and back in {:?}",
                started.elapsed()
            );
        }
    };
    let both = async { tokio::join!(paused, beside) };
    tokio::time::timeout(Duration::from_secs(60), both)
        .await
        .expect("paused readers held the others up");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn paused_readers_hold_up_nobody_between_relays() {
    let mut deployment = Deployment::direct(OWN_LISTENERS).await;
    deployment.add("home", "").await;
    let pair = Pair::start(&mut deployment).await;
    deployment.until_status("home", StatusCode::OK).await;
    let home = deployment.tenant("home");
    let session = home.session("ann").await;
    let host = Host::start(&home.relay_url).await;
    let linked = link(&home, &session, &host).await;
    let running = connector(&home, &linked);
    running.ready().await;
    others_pass_paused_readers(&deployment, &pair.addresses, &hostname(&linked)).await;
    running.stop().await;
    host.stop();
    pair.stop().await;
    deployment.stop().await;
}
