//! T3 Connect on several relays of one cluster: a host is connected to one of
//! them, and requests for it arrive at any.

use std::{
    collections::BTreeMap,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use bytes::Bytes;
use chrono::Utc;
use futures_util::{SinkExt, StreamExt};
use http::{Request, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use rcgen::{CertificateParams, ExtendedKeyUsagePurpose, KeyPair, SanType};
use serde_json::json;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt},
    sync::watch,
};
use tokio_tungstenite::tungstenite::Message;
use tokio_util::sync::CancellationToken;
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
    passkeys,
    support::{
        Answer, Deployment, ENVIRONMENT_ID, Host, INCARNATION, by_byte_streams, free_port,
        start_proxy, start_steered_proxy,
    },
};

/// The names of a cluster's relays.
pub fn nodes(count: u8) -> Vec<String> {
    let name = |n| format!("relay-{}", char::from(b'a' + n));
    (0..count).map(name).collect()
}

struct Peer {
    chain: String,
    key: String,
    der: Vec<u8>,
    endpoint: quinn::Endpoint,
}

pub fn boot(node: &str) -> String {
    format!("{node}-boot")
}

/// Each relay's certificate and listener for the others, and their CA.
fn peers(nodes: &[String]) -> (Vec<Peer>, String) {
    let new_key = || KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).expect("a key");
    let ca_key = new_key();
    let mut ca = CertificateParams::default();
    ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca = ca.self_signed(&ca_key).expect("a CA");
    let issuer = rcgen::Issuer::from_ca_cert_der(ca.der(), &ca_key).expect("an issuer");
    let peers = nodes.iter().map(|node| {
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
    (peers.collect(), ca.pem())
}

/// Signed membership of all relays.  It lasts for 60 seconds, the longest a
/// record may.
fn bindings(nodes: &[String], peers: &[Peer]) -> BTreeMap<String, VerifiedPeerBinding> {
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
            minimum_versions: nodes.iter().map(|node| (node.clone(), 1)).collect(),
            issued_at: from,
            not_before: from,
            expires_at: from + chrono::Duration::seconds(30),
        })
        .expect("a checkpoint");
    verifier
        .verify_checkpoint(&checkpoint, "t3-cluster-test-nonce", now)
        .expect("a valid checkpoint");
    nodes
        .iter()
        .zip(peers)
        .map(|(node, peer)| {
            let spki = spki_sha256_from_der(&peer.der).expect("a key").to_hex();
            let record = issuer
                .sign_membership_bytes(MembershipRecord {
                    schema_version: MEMBERSHIP_SCHEMA_VERSION,
                    deployment_id: "t3".to_owned(),
                    deployment_incarnation: INCARNATION.to_owned(),
                    node_id: node.clone(),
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
            (node.clone(), binding)
        })
        .collect()
}

/// Relays that serve one deployment together.
pub struct Relays {
    relays: Vec<(Service, RunningRelay)>,
    peers: Vec<Peer>,
    bindings: watch::Sender<BTreeMap<String, VerifiedPeerBinding>>,
    /// Where each serves T3 Connect.
    pub addresses: Vec<SocketAddr>,
}

impl Relays {
    /// Replace the deployment's relay with `count`.  Connections of its
    /// connectors go to each in turn.
    pub async fn start(deployment: &mut Deployment, count: u8) -> Self {
        Self::mixed(deployment, count, None).await
    }

    /// The same, with one relay that refuses what others send it for the HTTP
    /// proxy, as one from before it does.
    async fn mixed(deployment: &mut Deployment, count: u8, older: Option<usize>) -> Self {
        deployment.stop_relay().await;
        let nodes = nodes(count);
        let (peers, ca) = peers(&nodes);
        let bindings = watch::Sender::new(bindings(&nodes, &peers));
        let mut all = Self {
            relays: Vec::new(),
            peers: Vec::new(),
            bindings: bindings.clone(),
            addresses: Vec::new(),
        };
        for (index, node) in nodes.iter().enumerate() {
            let peer = &peers[index];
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
            let others = peers.iter().filter(|other| other.der != peer.der);
            let pins = others.map(|other| spki_sha256_from_der(&other.der).expect("a key"));
            let pins = ApprovedPeerPins::new(pins).expect("pins");
            let limits = PeerTransportLimits::default();
            let known = bindings.subscribe();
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
                    let binding = known.borrow().get(node).cloned();
                    async move {
                        binding.ok_or_else(|| PeerRuntimeError::Membership("unknown".to_owned()))
                    }
                }),
                node.clone(),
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
            // Production generates the peer's boot ID at startup. The
            // configuration passed to the public service has no boot ID.
            config.boot_id.clear();
            let service = public::start_with_store(&config, &relay, catalog, store)
                .await
                .expect("T3 Connect");
            all.addresses.push(service.address());
            all.relays.push((service, relay));
        }
        all.peers = peers;
        deployment.proxy = start_proxy(all.addresses.iter().map(SocketAddr::port).collect()).await;
        all
    }

    /// Sign the membership again, for relays that run longer than it lasts.
    fn renew(&self) {
        let nodes = nodes(u8::try_from(self.peers.len()).expect("a few"));
        self.bindings.send_replace(bindings(&nodes, &self.peers));
    }

    /// Stop the first as an update does; the others go on.
    async fn stop_one(&mut self) {
        self.addresses.remove(0);
        let (service, relay) = self.relays.remove(0);
        service.shutdown().await;
        relay.shutdown().await.expect("relay stops");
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
async fn a_remote_control_owner_does_not_wake_a_returning_device() {
    use crate::links::{App, WEB_SCOPES};
    use crate::support::proxy_connection;
    use tokio::{
        net::TcpListener,
        time::{Instant, timeout, timeout_at},
    };

    const RETURN_SECONDS: u64 = 10;
    let mut deployment = Deployment::direct(OWN_LISTENERS).await;
    deployment
        .config
        .public
        .as_mut()
        .unwrap()
        .http_forward
        .device_return_seconds = RETURN_SECONDS;
    deployment.add("home", "").await;
    let pair = Relays::start(&mut deployment, 2).await;
    deployment.until_status("home", StatusCode::OK).await;
    deployment.proxy = start_proxy(vec![pair.addresses[0].port()]).await;
    let home = deployment.tenant("home");
    let session = home.session("ann").await;
    let app = App::sign_in(&home, &session, "t3-web", WEB_SCOPES).await;
    let host = Host::start(&home.relay_url).await;
    let linked = link(&home, &session, &host).await;
    let here = connector(&home, &linked);
    here.ready().await;
    // Use lower bounds for both fallback deadlines. Starting the clock
    // after data attachment would let an expired wait masquerade as a wake.
    let departure_limit = Instant::now() + Duration::from_secs(RETURN_SECONDS);
    here.stop().await;
    timeout(Duration::from_secs(3), async {
        while !pair.relays[0]
            .1
            .snapshot()
            .await
            .unwrap()
            .sessions
            .is_empty()
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the ingress observed departure");

    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    deployment.proxy = format!("http://{}", proxy.local_addr().unwrap());
    let home = deployment.tenant("home");
    let running = connector(&home, &linked);
    let port = pair.addresses[1].port();
    let owner = &pair.relays[1].1;
    // Bootstrap and control run normally. The next socket is the data
    // attachment, which can be delayed independently of the owner claim.
    let (data, session) = timeout(Duration::from_secs(5), async {
        loop {
            let (client, _) = proxy.accept().await.unwrap();
            if let Some(session) = owner.snapshot().await.unwrap().sessions.into_iter().next() {
                break (client, session);
            }
            tokio::spawn(proxy_connection(client, port));
        }
    })
    .await
    .expect("control established and data requested");
    assert_eq!(session.attached_sockets, 1);
    let (_, store) = deployment.shared().await;
    let node = &nodes(2)[1];
    let process = tunnel_public::process_name(node, &boot(node));
    let proxy_report = |name: &str| store.key("http-proxy-relay", &[name]);
    for (name, advertised) in [
        (&process, true),
        (&tunnel_public::process_name(node, ""), false),
    ] {
        assert_eq!(
            store
                .load::<u32>(&proxy_report(name), "capability")
                .await
                .unwrap()
                .value
                .is_some(),
            advertised,
            "proxy capabilities must identify the live boot"
        );
    }
    let key = store.key(
        "http-ready",
        &[&process, &session.tenant_id, &session.device_id],
    );
    let mut redis = deployment.plain_redis().await;
    let stale = format!("SET {key} {}:previous EX 10\r\n", session.epoch);
    redis.write_all(stale.as_bytes()).await.unwrap();
    let mut line = String::new();
    tokio::io::BufReader::new(redis)
        .read_line(&mut line)
        .await
        .unwrap();
    assert_eq!(line, "+OK\r\n");
    let mut reads = deployment.watch_redis(&key).await;
    let path = format!("/v1/environments/{ENVIRONMENT_ID}/connect");
    {
        host.hold_mint.send_replace(true);
        let mut calls = host.calls.clone();
        // This ordinary link has a five-second return budget from API entry.
        let fallback = departure_limit.min(Instant::now() + Duration::from_secs(5));
        let answer = app.call(&home, "POST", &path, json!({}));
        tokio::pin!(answer);
        // The second read proves that the first routing hint and the stale
        // readiness record did not end this wait.
        let twice = async {
            for _ in 0..2 {
                while !reads.recv().await.unwrap().contains("\"GET\"") {}
            }
        };
        tokio::select! {
            biased;
            _ = &mut answer => panic!("woke before the data socket"),
            checked = timeout(Duration::from_secs(4), twice) => checked.expect("two checks"),
        }
        assert_eq!(*host.calls.borrow(), (0, 0));
        assert_eq!(
            owner.snapshot().await.unwrap().sessions[0].attached_sockets,
            1
        );
        tokio::spawn(proxy_connection(data, port));
        // Keep the reply at the host until this exact session has been
        // advertised and read and the credential was issued before fallback.
        let published = format!(
            r#""SET" "{key}" "{}:{}" "PX""#,
            session.epoch, session.session_id
        );
        let issued = async {
            running.ready().await;
            while !reads.recv().await.unwrap().contains(&published) {}
            while !reads.recv().await.unwrap().contains("\"GET\"") {}
            calls.changed().await.expect("host observed the request");
            assert_eq!(*calls.borrow(), (0, 1));
        };
        tokio::select! {
            biased;
            _ = &mut answer => panic!("answered while the host held the reply"),
            ready = timeout_at(fallback, issued) => ready.expect("data report woke the waiting request"),
        }
        // timeout_at polls the inner future first, including on a late wake.
        assert!(Instant::now() < fallback, "mint could have followed expiry");
        host.hold_mint.send_replace(false);
        let response = timeout(Duration::from_secs(3), answer)
            .await
            .expect("released the sole mint reply");
        assert_eq!(response.ok()["credential"], "minted");
    }
    assert_eq!(*host.calls.borrow(), (0, 1));
    running.stop().await;
    host.stop();
    pair.stop().await;
    deployment.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_host_on_one_relay_is_reached_through_another() {
    let mut deployment = Deployment::direct(OWN_LISTENERS).await;
    deployment.add("home", "").await;
    let pair = Relays::start(&mut deployment, 2).await;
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

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn hosts_on_eight_relays_are_reached_through_each_and_survive_a_stop() {
    const RELAYS: u8 = 8;
    let tenants = ["one", "two", "three", "four"];
    let mut deployment = Deployment::direct(OWN_LISTENERS).await;
    for tenant in tenants {
        deployment.add(tenant, "").await;
    }
    let mut relays = Relays::start(&mut deployment, RELAYS).await;
    for tenant in tenants {
        deployment.until_status(tenant, StatusCode::OK).await;
    }

    let mut hosts = Vec::new();
    for tenant in tenants {
        let tenant = deployment.tenant(tenant);
        let session = tenant.session("ann").await;
        let host = Host::start(&tenant.relay_url).await;
        let linked = link(&tenant, &session, &host).await;
        let running = connector(&tenant, &linked);
        running.ready().await;
        hosts.push((hostname(&linked), host, running));
    }

    // Seven of the eight do not hold the host's connection.
    let seen_everywhere = async |addresses: &[SocketAddr]| {
        for (name, ..) in &hosts {
            for address in addresses {
                let request = Request::get("/seen").header(header::HOST, name);
                let answer = deployment.send_to(*address, name, request, "").await;
                if answer.status != StatusCode::OK {
                    return Err((name.clone(), *address, answer.status));
                }
            }
        }
        Ok(())
    };
    seen_everywhere(&relays.addresses).await.expect("reached");

    // Each host whose relay stops finds another by itself.
    relays.stop_one().await;
    let survivors = relays.addresses.clone();
    let back = tokio::time::timeout(Duration::from_secs(20), async {
        while seen_everywhere(&survivors).await.is_err() {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    });
    back.await
        .expect("every host is reached through every relay again");

    for (_, host, running) in hosts {
        running.stop().await;
        host.stop();
    }
    relays.stop().await;
    deployment.stop().await;
}

/// The status, and what a request that was not answered as asked got instead.
fn seen_or_why(answer: Result<Answer, hyper::Error>) -> (StatusCode, String) {
    match answer {
        Ok(answer) if answer.status == StatusCode::OK => (answer.status, String::new()),
        Ok(answer) => (answer.status, answer.text()),
        Err(cut) => (StatusCode::BAD_GATEWAY, format!("cut off: {cut}")),
    }
}

/// A host goes from relay to relay while requests for it arrive at each.  Once
/// it is connected again, no relay goes by where it was before.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_host_that_moves_between_relays_is_reached_at_once() {
    const RELAYS: usize = 3;
    let mut deployment = Deployment::direct(OWN_LISTENERS).await;
    deployment.add("home", "").await;
    let relays = Relays::start(&mut deployment, RELAYS as u8).await;
    let ports: Vec<_> = relays.addresses.iter().map(SocketAddr::port).collect();
    let steer = watch::Sender::new(ports[0]);
    deployment.proxy = start_steered_proxy(steer.subscribe()).await;
    deployment.until_status("home", StatusCode::OK).await;

    let home = deployment.tenant("home");
    let session = home.session("ann").await;
    let host = Host::start(&home.relay_url).await;
    let linked = link(&home, &session, &host).await;
    let name = hostname(&linked);
    let mut running = connector(&home, &linked);
    running.ready().await;

    let began = Instant::now();
    let stop = CancellationToken::new();
    // What every relay answers, all the time.
    let asked = futures_util::future::join_all(relays.addresses.iter().map(|address| {
        let (deployment, name, stop) = (&deployment, &name, &stop);
        async move {
            let mut answers = Vec::new();
            while !stop.is_cancelled() {
                let at = began.elapsed();
                let request = Request::get("/seen").header(header::HOST, name);
                let answer = deployment.try_send_to(*address, name, request, "");
                let (status, why) = seen_or_why(answer.await);
                answers.push((at, began.elapsed(), status, why));
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            answers
        }
    }));
    let moves = async {
        let mut back = Vec::new();
        for next in [1, 2, 0, 1] {
            tokio::time::sleep(Duration::from_millis(1500)).await;
            let left = began.elapsed();
            steer.send_replace(ports[next]);
            running.stop().await;
            running = connector(&home, &linked);
            running.ready().await;
            back.push((left, began.elapsed()));
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
        stop.cancel();
        (back, running)
    };
    let (answers, (moves, running)) = tokio::join!(asked, moves);
    // A request that its old relay may have passed on in the tenth of a second
    // it takes to go is not tried again.  Every other one has only to wait.
    let going = Duration::from_millis(100);
    let mut late = Vec::new();
    for (relay, answers) in answers.iter().enumerate() {
        for (n, (left, back)) in moves.iter().enumerate() {
            let until = moves.get(n + 1).map_or(Duration::MAX, |next| next.0);
            let failed = answers.iter().filter(|(asked, ended, status, _)| {
                *status != StatusCode::OK && asked >= left && *ended < until
            });
            let (during, after): (Vec<_>, Vec<_>) = failed.partition(|it| it.0 < *back);
            eprintln!(
                "move {n} seen at relay {relay}: away {:?}, {} failed then, {} after{}",
                *back - *left,
                during.len(),
                after.len(),
                after
                    .last()
                    .map_or(String::new(), |(asked, _, status, why)| {
                        format!(
                            ", the last {:?} after it was back: {status} {why:.90}",
                            *asked - *back
                        )
                    })
            );
            for (asked, ended, status, why) in &during {
                let (asked, took) = (asked.saturating_sub(*left), *ended - *asked);
                eprintln!(
                    "move {n}   asked {asked:?} after it left, took {took:?}: {status} {why:.90}"
                );
            }
            late.extend(during.into_iter().filter(|it| it.0 > *left + going));
            late.extend(after);
        }
    }
    running.stop().await;
    host.stop();
    relays.stop().await;
    deployment.stop().await;
    assert!(
        late.is_empty(),
        "{} requests failed that had only to wait",
        late.len()
    );
}

/// A host that was linked and connected, on the relay that `steer` names.
async fn steered(
    deployment: &mut Deployment,
    relays: &Relays,
    tenants: &[&str],
) -> (watch::Sender<u16>, Vec<u16>) {
    let ports: Vec<_> = relays.addresses.iter().map(SocketAddr::port).collect();
    let steer = watch::Sender::new(ports[0]);
    deployment.proxy = start_steered_proxy(steer.subscribe()).await;
    for tenant in tenants {
        deployment.until_status(tenant, StatusCode::OK).await;
    }
    (steer, ports)
}

/// Many requests at once for a host that left and stays away: each ends soon
/// after two seconds, and the same relay serves another host all the while.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_host_that_stays_away_holds_no_one_else_up() {
    let mut deployment = Deployment::direct(OWN_LISTENERS).await;
    deployment.add("home", "").await;
    deployment.add("other", "").await;
    let relays = Relays::start(&mut deployment, 3).await;
    let _steer = steered(&mut deployment, &relays, &["home", "other"]).await;

    let mut hosts = Vec::new();
    for tenant in ["home", "other"] {
        let tenant = deployment.tenant(tenant);
        let session = tenant.session("ann").await;
        let host = Host::start(&tenant.relay_url).await;
        let linked = link(&tenant, &session, &host).await;
        let running = connector(&tenant, &linked);
        running.ready().await;
        hosts.push((hostname(&linked), host, running));
    }
    let (other, other_host, other_running) = hosts.pop().expect("other");
    let (gone, gone_host, gone_running) = hosts.pop().expect("home");
    let ask = async |name: &str, relay: usize| {
        let at = Instant::now();
        let request = Request::get("/seen").header(header::HOST, name);
        let address = relays.addresses[relay % 3];
        let answer = deployment.send_to(address, name, request, "").await;
        (answer.status, at.elapsed(), answer.text())
    };
    for relay in 0..3 {
        assert_eq!(ask(&gone, relay).await.0, StatusCode::OK);
        assert_eq!(ask(&other, relay).await.0, StatusCode::OK);
    }
    // As many at once for the host that stays, for what this machine can do.
    let many = async |name: &str| {
        let asked = futures_util::future::join_all((0..200).map(|n| ask(name, n))).await;
        let slowest = asked.iter().map(|it| it.1).max().expect("some");
        (asked, slowest)
    };
    let (served, usual) = many(&other).await;
    // One client gets no more than this at a time, and is told so at once.
    let kept = served.iter().filter(|it| it.0 == StatusCode::OK).count();
    assert!(kept >= 60, "{kept}");

    gone_running.stop().await;
    let stop = CancellationToken::new();
    let meanwhile = async {
        // The first moments are the 200 handshakes themselves.
        let handshakes = usual + Duration::from_millis(100);
        tokio::time::sleep(handshakes.min(Duration::from_secs(1))).await;
        let mut slowest = Duration::ZERO;
        let mut n = 0;
        while !stop.is_cancelled() {
            let (status, took, why) = ask(&other, n).await;
            assert_eq!(status, StatusCode::OK, "{why}");
            slowest = slowest.max(took);
            n += 1;
        }
        (n, slowest)
    };
    let asked = async {
        let asked = many(&gone).await;
        stop.cancel();
        asked
    };
    let ((refused, slowest), (others, other_slowest)) = tokio::join!(asked, meanwhile);
    let (_, later) = many(&gone).await;
    eprintln!(
        "200 at once: usual {usual:?}, {kept} served; for the host that left {slowest:?}, and {later:?} \
         after that; {others} for the other host meanwhile, the slowest {other_slowest:?}"
    );
    for (_, host, running) in [(other, other_host, other_running)] {
        running.stop().await;
        host.stop();
    }
    gone_host.stop();
    relays.stop().await;
    deployment.stop().await;
    assert!(
        refused
            .iter()
            .all(|it| it.0 == StatusCode::SERVICE_UNAVAILABLE)
    );
    assert!(slowest < Duration::from_secs(3) + usual, "{slowest:?}");
    // One after another in the second that is left, each with a handshake,
    // unless this machine is too busy for that.
    let calm = usual < Duration::from_secs(2);
    assert!(others >= 3 || !calm, "{others}");
    assert!(
        other_slowest < Duration::from_millis(500).max(usual),
        "{other_slowest:?}"
    );
    assert!(later < Duration::from_secs(1) + usual, "{later:?}");
}

/// A host goes to another relay and back, twice, as fast as it can.
/// Afterwards every relay reaches it at once.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_host_that_goes_back_and_forth_is_reached_at_once() {
    let mut deployment = Deployment::direct(OWN_LISTENERS).await;
    deployment.add("home", "").await;
    let relays = Relays::start(&mut deployment, 3).await;
    let (steer, ports) = steered(&mut deployment, &relays, &["home"]).await;
    let home = deployment.tenant("home");
    let session = home.session("ann").await;
    let host = Host::start(&home.relay_url).await;
    let linked = link(&home, &session, &host).await;
    let name = hostname(&linked);
    let mut running = connector(&home, &linked);
    running.ready().await;

    let began = Instant::now();
    let stop = CancellationToken::new();
    // Four callers at each relay, all the time.
    let asked = futures_util::future::join_all((0..12).map(|n| {
        let (deployment, name, stop) = (&deployment, &name, &stop);
        let address = relays.addresses[n % 3];
        async move {
            let mut answers = Vec::new();
            while !stop.is_cancelled() {
                let at = began.elapsed();
                let request = Request::get("/seen").header(header::HOST, name);
                let answer = deployment.try_send_to(address, name, request, "");
                let (status, why) = seen_or_why(answer.await);
                answers.push((n % 3, at, began.elapsed(), status, why));
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            answers
        }
    }));
    let moves = async {
        tokio::time::sleep(Duration::from_millis(500)).await;
        let left = began.elapsed();
        for next in [1, 0, 1, 0] {
            steer.send_replace(ports[next]);
            running.stop().await;
            running = connector(&home, &linked);
            running.ready().await;
        }
        let back = began.elapsed();
        tokio::time::sleep(Duration::from_secs(3)).await;
        stop.cancel();
        (left, back, running)
    };
    let (answers, (left, back, running)) = tokio::join!(asked, moves);
    let answers: Vec<_> = answers.into_iter().flatten().collect();
    let failed: Vec<_> = answers.iter().filter(|it| it.3 != StatusCode::OK).collect();
    let late: Vec<_> = failed.iter().filter(|it| it.1 >= back).collect();
    let slowest = answers.iter().map(|it| it.2 - it.1).max().expect("some");
    eprintln!(
        "four moves in {:?}: {} requests, {} failed, {} of them asked after it was back; \
         the slowest {slowest:?}",
        back - left,
        answers.len(),
        failed.len(),
        late.len()
    );
    for (relay, asked, ended, status, why) in &failed {
        let (asked, took) = (asked.saturating_sub(left), *ended - *asked);
        eprintln!(
            "relay {relay}, asked {asked:?} after it left, took {took:?}: {status} {why:.90}"
        );
    }
    running.stop().await;
    host.stop();
    relays.stop().await;
    deployment.stop().await;
    assert!(back - left < Duration::from_secs(4), "{:?}", back - left);
    assert!(late.is_empty());
}

/// A host leaves its relay with requests on their way to it.  Those that only
/// read are answered from its next relay.  The host may have acted on any
/// other, so it gets that one once and its sender is told.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_read_on_its_way_to_a_host_that_moves_is_sent_again() {
    if by_byte_streams() {
        return;
    }
    let mut deployment = Deployment::direct(OWN_LISTENERS).await;
    deployment.add("home", "").await;
    let relays = Relays::start(&mut deployment, 3).await;
    let (steer, ports) = steered(&mut deployment, &relays, &["home"]).await;
    let home = deployment.tenant("home");
    let session = home.session("ann").await;
    let host = Host::start(&home.relay_url).await;
    let linked = link(&home, &session, &host).await;
    let name = hostname(&linked);
    let running = connector(&home, &linked);
    running.ready().await;

    // The last has a body.
    let kinds = [("GET", ""), ("HEAD", ""), ("POST", ""), ("PUT", "x")];
    let sent = futures_util::future::join_all((0..12).map(|n| {
        let (deployment, name, address) = (&deployment, &name, relays.addresses[n % 3]);
        async move {
            let (method, body) = kinds[n / 3];
            let request = Request::builder()
                .method(method)
                .uri(format!("/slow/{method}{n}"))
                .header(header::HOST, name);
            let answer = deployment.try_send_to(address, name, request, body).await;
            (method, format!("{method}{n}"), seen_or_why(answer))
        }
    }));
    let moves = async {
        let mut arrived = host.hooks.subscribe();
        let all = arrived.wait_for(|notes| notes.len() == 12);
        let all = tokio::time::timeout(Duration::from_secs(5), all).await;
        drop(all.expect("in time").expect("a host"));
        steer.send_replace(ports[1]);
        running.stop().await;
        let running = connector(&home, &linked);
        running.ready().await;
        running
    };
    let (answers, running) = tokio::join!(sent, moves);
    let notes = host.hooks.borrow().clone();
    running.stop().await;
    host.stop();
    relays.stop().await;
    deployment.stop().await;
    for (method, id, (status, why)) in answers {
        let times = notes.iter().filter(|note| **note == id).count();
        let wanted = match method {
            "GET" | "HEAD" => (StatusCode::OK, 2),
            _ => (StatusCode::BAD_GATEWAY, 1),
        };
        assert_eq!((status, times), wanted, "{id}: {why}");
    }
}

/// The same moves while each caller posts without a body, or opens a WebSocket
/// and says something.  The host gets each post at most once, and a WebSocket
/// that opened after a second try works like any other.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_host_that_goes_back_and_forth_gets_nothing_twice() {
    let mut deployment = Deployment::direct(OWN_LISTENERS).await;
    deployment.add("home", "").await;
    let relays = Relays::start(&mut deployment, 3).await;
    let (steer, ports) = steered(&mut deployment, &relays, &["home"]).await;
    let home = deployment.tenant("home");
    let session = home.session("ann").await;
    let host = Host::start(&home.relay_url).await;
    let linked = link(&home, &session, &host).await;
    let name = hostname(&linked);
    let mut running = connector(&home, &linked);
    running.ready().await;

    let began = Instant::now();
    let stop = tokio_util::sync::CancellationToken::new();
    let posts = futures_util::future::join_all((0..9).map(|n| {
        let (deployment, name, stop) = (&deployment, &name, &stop);
        let address = relays.addresses[n % 3];
        async move {
            let mut answers = Vec::new();
            while !stop.is_cancelled() {
                let id = format!("n{n}x{}", answers.len());
                let request = Request::post(format!("/upload/{id}")).header(header::HOST, name);
                let answer = deployment.try_send_to(address, name, request, "");
                answers.push((id, seen_or_why(answer.await)));
            }
            answers
        }
    }));
    let sockets = futures_util::future::join_all((0..6).map(|n| {
        let (deployment, name, stop) = (&deployment, &name, &stop);
        let address = relays.addresses[n % 3];
        async move {
            let mut opened = Vec::new();
            while !stop.is_cancelled() {
                let stream = deployment.dial_at(address, name).await;
                let url = format!("wss://{name}/ws");
                let Ok((mut socket, _)) = tokio_tungstenite::client_async(url, stream).await else {
                    continue;
                };
                let open = began.elapsed();
                let message = Message::text("hello");
                let said = async {
                    socket.send(message.clone()).await.ok()?;
                    socket.next().await?.ok()
                };
                let back = tokio::time::timeout(Duration::from_secs(5), said).await;
                let echoed = back.ok().flatten() == Some(message);
                opened.push((open, began.elapsed(), echoed));
            }
            opened
        }
    }));
    let moves = async {
        let mut left = Vec::new();
        for next in [1, 0, 1, 0] {
            tokio::time::sleep(Duration::from_millis(250)).await;
            left.push(began.elapsed());
            steer.send_replace(ports[next]);
            running.stop().await;
            running = connector(&home, &linked);
            running.ready().await;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        stop.cancel();
        (left, running)
    };
    let (posts, sockets, (left, running)) = tokio::join!(posts, sockets, moves);
    let notes = host.hooks.borrow().clone();
    running.stop().await;
    host.stop();
    relays.stop().await;
    deployment.stop().await;

    let posts: Vec<_> = posts.into_iter().flatten().collect();
    let sockets: Vec<_> = sockets.into_iter().flatten().collect();
    let failed = posts.iter().filter(|it| it.1.0 != StatusCode::OK).count();
    let silent: Vec<_> = sockets.iter().filter(|it| !it.2).collect();
    eprintln!(
        "{} posts, {failed} failed; {} WebSockets opened, {} were cut off",
        posts.len(),
        sockets.len(),
        silent.len()
    );
    for (id, (status, why)) in &posts {
        let times = notes
            .iter()
            .filter(|it| **it == format!("{id} began"))
            .count();
        assert!(times <= 1, "{id} arrived {times} times");
        assert!(times == 1 || *status != StatusCode::OK, "{id}: {why}");
    }
    // Opened on the old session, which says so a moment later.
    let going = Duration::from_millis(100);
    for (open, ended, _) in silent {
        let moved = left.iter().any(|at| open <= &(*at + going) && at <= ended);
        assert!(moved, "open at {open:?}, silent until {ended:?}: {left:?}");
    }
    assert!(!sockets.is_empty());
}

/// Uploads whose first bytes the relay already has when the host moves.  The
/// host gets each at most once, and takes none for whole that is not.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn an_upload_is_never_repeated_or_cut_short_by_a_move() {
    const PIECES: usize = 24;
    const PIECE: usize = 16 * 1024;
    let mut deployment = Deployment::direct(OWN_LISTENERS).await;
    deployment.add("home", "").await;
    let relays = Relays::start(&mut deployment, 3).await;
    let (steer, ports) = steered(&mut deployment, &relays, &["home"]).await;
    let home = deployment.tenant("home");
    let session = home.session("ann").await;
    let host = Host::start(&home.relay_url).await;
    let linked = link(&home, &session, &host).await;
    let name = hostname(&linked);
    let mut running = connector(&home, &linked);
    running.ready().await;

    let (status, usual) = {
        let at = Instant::now();
        let pieces = vec![axum::body::Bytes::from(vec![1; PIECE]); PIECES];
        let gap = Duration::from_millis(20);
        let answer = deployment
            .upload_to(relays.addresses[1], &name, "/upload/first", pieces, gap)
            .await;
        (answer.map(|it| it.status), at.elapsed())
    };
    assert_eq!(status, Some(StatusCode::OK));

    let began = Instant::now();
    // One every 50 ms, each about half a second long.  A device has 64 places,
    // and those that waited for it take theirs together: on a busy machine a
    // move of nearly two seconds would leave some of twice as many without.
    let uploads = futures_util::future::join_all((0..90usize).map(|n| {
        let (deployment, name) = (&deployment, &name);
        let address = relays.addresses[n % 3];
        async move {
            tokio::time::sleep(Duration::from_millis(50) * u32::try_from(n).expect("few")).await;
            let asked = began.elapsed();
            let pieces: Vec<_> = (0..PIECES)
                .map(|piece| {
                    let byte = u8::try_from((n + piece) % 251).expect("a byte");
                    axum::body::Bytes::from(vec![byte; PIECE])
                })
                .collect();
            let hash =
                t3_connect::contract::base64url(&t3_connect::contract::sha256(&pieces.concat()));
            let path = format!("/upload/n{n}");
            let gap = Duration::from_millis(20);
            let answer = deployment
                .upload_to(address, name, &path, pieces, gap)
                .await;
            (n, asked, began.elapsed(), answer, hash)
        }
    }));
    let moves = async {
        let mut away = Vec::new();
        for next in [1, 2, 0] {
            tokio::time::sleep(Duration::from_millis(1000)).await;
            let left = began.elapsed();
            steer.send_replace(ports[next]);
            running.stop().await;
            // Long enough for some uploads to begin: a move alone takes less
            // than the 50 ms between two of them.
            tokio::time::sleep(Duration::from_millis(150)).await;
            running = connector(&home, &linked);
            running.ready().await;
            away.push((left, began.elapsed()));
        }
        (away, running)
    };
    let (answers, (away, running)) = tokio::join!(uploads, moves);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let notes = host.hooks.borrow().clone();
    let count = |note: &str| notes.iter().filter(|it| *it == note).count();
    let whole = PIECES * PIECE;
    let (mut done, mut broken, mut waited) = (0, 0, 0);
    let mut faults = Vec::new();
    for (n, asked, ended, answer, hash) in &answers {
        let began = count(&format!("n{n} began"));
        let complete = count(&format!("n{n} whole {whole}"));
        let any = notes
            .iter()
            .filter(|it| it.starts_with(&format!("n{n} whole ")))
            .count();
        let ok = answer
            .as_ref()
            .is_some_and(|it| it.status == StatusCode::OK);
        // Asked while the host was away, and taken once it was back.  Its old
        // relay may still pass one on in the tenth of a second it takes to go,
        // and nobody can tell then how far that one came.
        let gone = Duration::from_millis(100);
        let while_away = away.iter().any(|it| it.0 + gone <= *asked && *asked < it.1);
        if ok {
            done += 1;
            waited += usize::from(while_away);
        } else {
            broken += 1;
            // A relay waits until 2 s after the host left, however late it is
            // asked.  On a busy machine a host may take longer to come back, or
            // leave again before all have reached it.
            let next = away.iter().position(|it| *asked < it.1);
            let in_time = next.is_some_and(|it| {
                away[it].1 < away[it].0 + Duration::from_millis(1500)
                    && away.get(it + 1).is_none_or(|it| *ended < it.0)
            });
            if while_away && in_time && began == 0 {
                let why = answer.as_ref().map(|it| (it.status, it.text()));
                faults.push(format!(
                    "n{n} at relay {}, sent {:?} after it left, was refused after {:?}: {why:?}",
                    n % 3,
                    away.iter()
                        .filter(|it| it.0 <= *asked)
                        .map(|it| *asked - it.0)
                        .min(),
                    *ended - *asked
                ));
            }
        }
        if began > 1 {
            faults.push(format!("n{n} reached the host {began} times"));
        }
        if any != complete {
            faults.push(format!("n{n} seemed whole and was cut short"));
        }
        if ok && (complete != 1 || answer.as_ref().is_none_or(|it| it.text() != *hash)) {
            faults.push(format!("n{n} was answered and did not arrive as sent"));
        }
    }
    eprintln!(
        "away {:?}: {done} uploads arrived whole, {waited} of them sent while it was away; \
         {broken} broke off with their connection; one alone took {usual:?}",
        away.iter().map(|it| it.1 - it.0).collect::<Vec<_>>()
    );
    running.stop().await;
    host.stop();
    relays.stop().await;
    deployment.stop().await;
    assert!(faults.is_empty(), "{faults:#?}");
    // Each move meets some, unless the machine had no time for them.
    let calm = away
        .iter()
        .all(|it| it.1 - it.0 < Duration::from_millis(700))
        && usual < Duration::from_secs(1);
    assert!(
        !calm || (waited > 0 && broken > 0),
        "the moves met no upload"
    );
}

/// Whether requests go through the HTTP proxy when they arrive at `address`.
pub(super) async fn is_proxied(deployment: &Deployment, address: SocketAddr, name: &str) -> bool {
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
    let nodes = nodes(2);
    let [new, old] = [0, 1];
    let pair = Relays::mixed(&mut deployment, 2, Some(old)).await;
    // An older relay never says that it knows the proxy.
    let (_, store) = deployment.shared().await;
    let said = store.key(
        "http-proxy-relay",
        &[&format!("{}/{}", nodes[old], boot(&nodes[old]))],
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
        // It is on its way for a moment, on either path.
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
    let pair = Relays::start(&mut deployment, 2).await;
    let nodes = nodes(2);
    let [asked, owner] = [0, 1];
    // Said when it started, and again only after 20 seconds.
    let (_, store) = deployment.shared().await;
    let said = store.key(
        "http-proxy-relay",
        &[&format!("{}/{}", nodes[owner], boot(&nodes[owner]))],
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

/// Have `body` sent back, and read nothing of it after the head until `go_on`
/// is cancelled.
async fn sent_back(
    deployment: &Deployment,
    address: SocketAddr,
    name: &str,
    body: Bytes,
    go_on: &CancellationToken,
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
    go_on.cancelled().await;
    let back = answer.into_body().collect().await.expect("the whole body");
    assert!(back.to_bytes() == body, "other bytes came back");
    driver.abort();
}

/// Six readers of each relay stop in the middle, and what goes on beside them
/// is neither held up nor mixed up.
///
/// The readers go on only once everything beside them has ended.  So if they
/// hold it up, nothing ends, however fast the machine is; and a slow machine
/// alone cannot fail this.
async fn others_pass_paused_readers(deployment: &Deployment, addresses: &[SocketAddr], name: &str) {
    const MIB: usize = 1024 * 1024;
    let go_on = CancellationToken::new();
    let at_once = CancellationToken::new();
    at_once.cancel();
    let paused = addresses.iter().enumerate().flat_map(|(at, address)| {
        (1..=6).map(move |seed| (*address, noise(at as u64 * 100 + seed, 6 * MIB)))
    });
    let paused = futures_util::future::join_all(
        paused.map(|(address, body)| sent_back(deployment, address, name, body, &go_on)),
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
            let large = sent_back(deployment, *address, name, noise(7, 8 * MIB), &at_once);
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
        go_on.cancel();
    };
    let both = async { tokio::join!(paused, beside) };
    // Only ends a run that hangs.  It took 5 s alone and 50 beside all else.
    tokio::time::timeout(Duration::from_secs(300), both)
        .await
        .expect("paused readers held the others up");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn paused_readers_hold_up_nobody_between_relays() {
    let mut deployment = Deployment::direct(OWN_LISTENERS).await;
    deployment.add("home", "").await;
    let pair = Relays::start(&mut deployment, 2).await;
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

/// Not a test of its own: three relays for `accept.mjs --cluster`, which
/// starts this and says on stdin whom to invite.  They stop with stdin.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "serves scripts/t3-connect/accept.mjs --cluster"]
async fn relays_for_t3_code() {
    if std::env::var_os("T3_CONNECT_CLUSTER").is_none() {
        return;
    }
    let mut deployment = Deployment::direct(OWN_LISTENERS).await;
    let settings = deployment.operator.add(&passkeys::file("home")).await;
    deployment.until_status("home", StatusCode::OK).await;
    let relays = Relays::start(&mut deployment, 3).await;
    deployment.until_status("home", StatusCode::OK).await;
    let ports: Vec<_> = relays.addresses.iter().map(SocketAddr::port).collect();
    let say = |value: serde_json::Value| println!("cluster {value}");
    say(json!({
        "settings": settings.expect("a tenant"),
        "ca": deployment.directory.join("ca.pem"),
        "ports": ports,
    }));
    let mut lines = tokio::io::BufReader::new(tokio::io::stdin()).lines();
    let mut renew = tokio::time::interval(Duration::from_secs(15));
    loop {
        tokio::select! {
            line = lines.next_line() => {
                let Some(person) = line.expect("stdin") else { break };
                let invited = deployment.operator.invite("home", &person, None).await;
                say(json!({ "invited": invited.expect("an invitation") }));
            }
            _ = renew.tick() => relays.renew(),
        }
    }
    relays.stop().await;
    deployment.stop().await;
}
