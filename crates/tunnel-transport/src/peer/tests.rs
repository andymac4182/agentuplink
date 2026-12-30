use super::*;

/// A checkout of a pooled connection copies no name, however it is routed.
#[test]
fn naming_a_connection_for_the_pool_moves_the_server_name() {
    let to = PeerDestination::new("127.0.0.1:1".parse().unwrap(), "peer.test");
    let (original, bytes) = (to.clone().on_link(2), to.server_name.as_ptr());
    let policy = PeerPolicyId::unique();
    let key = to.on_link(2).into_key(policy);
    assert_eq!(key, original.clone().into_key(policy));
    assert_ne!(key, original.clone().into_key(PeerPolicyId::unique()));
    let back = PeerDestination::from_key(key);
    assert_eq!(back, original);
    assert_eq!(back.server_name.as_ptr(), bytes);
}

#[test]
fn relay_ids_separate_shared_tls_names_and_join_alternate_routes() {
    use mesh_transport::admission::{
        AdmissionBudgetDirectory, AdmissionError, AdmissionLimits, AdmissionResource,
        AdmissionScope,
    };

    let shared_name = "relay-gateway.trust.example";
    let relay_a =
        PeerDestination::new("127.0.0.1:1".parse().unwrap(), shared_name).with_peer_id("relay-a");
    let relay_a_alternate =
        PeerDestination::new("127.0.0.1:2".parse().unwrap(), shared_name).with_peer_id("relay-a");
    let relay_b =
        PeerDestination::new("127.0.0.1:3".parse().unwrap(), shared_name).with_peer_id("relay-b");
    let relay_b_same_endpoint =
        PeerDestination::new(relay_a.address, shared_name).with_peer_id("relay-b");
    let standalone = PeerDestination::new("127.0.0.1:4".parse().unwrap(), shared_name);

    assert_eq!(relay_a.server_name, relay_b.server_name);
    assert_eq!(relay_a.admission_key(), "relay-a");
    assert_eq!(relay_a_alternate.admission_key(), relay_a.admission_key());
    assert_ne!(relay_a.admission_key(), relay_b.admission_key());
    assert_eq!(standalone.admission_key(), shared_name);
    let policy = PeerPolicyId::unique();
    assert_ne!(
        relay_a.clone().into_key(policy),
        relay_b_same_endpoint.clone().into_key(policy)
    );
    assert_eq!(
        PeerDestination::from_key(relay_a.clone().into_key(policy)),
        relay_a
    );

    let directory = AdmissionBudgetDirectory::new(
        AdmissionLimits::new(1, 1, 2, 8),
        AdmissionLimits::new(2, 2, 4, 16),
        2,
    )
    .unwrap();
    let a = directory
        .budget_for(relay_a.admission_key().to_owned())
        .unwrap();
    let a_alternate = directory
        .budget_for(relay_a_alternate.admission_key().to_owned())
        .unwrap();
    let b = directory
        .budget_for(relay_b.admission_key().to_owned())
        .unwrap();

    let a_connection = a.try_reserve(AdmissionResource::Connections, 1).unwrap();
    assert!(matches!(
        a_alternate.try_reserve(AdmissionResource::Connections, 1),
        Err(AdmissionError::BudgetExceeded {
            scope: AdmissionScope::Peer,
            ..
        })
    ));
    let b_connection = b.try_reserve(AdmissionResource::Connections, 1).unwrap();
    assert_eq!(directory.global_usage().connections.used, 2);
    drop((a_connection, b_connection));
    assert_eq!(directory.global_usage().connections.used, 0);
}

#[test]
fn destinations_without_ids_share_the_tls_name_budget_even_at_distinct_addresses() {
    use mesh_transport::admission::{
        AdmissionBudgetDirectory, AdmissionError, AdmissionLimits, AdmissionResource,
        AdmissionScope,
    };

    let directory = AdmissionBudgetDirectory::new(
        AdmissionLimits::new(1, 1, 1, 8),
        AdmissionLimits::new(2, 2, 2, 16),
        2,
    )
    .unwrap();
    let budget_for = |port| {
        let peer = PeerDestination::new(([127, 0, 0, 1], port).into(), "gateway.test");
        directory
            .budget_for(peer.admission_key().to_owned())
            .unwrap()
    };
    let first = budget_for(11);
    let second = budget_for(12);
    let held = first
        .try_reserve(AdmissionResource::Connections, 1)
        .unwrap();
    assert!(matches!(
        second.try_reserve(AdmissionResource::Connections, 1),
        Err(AdmissionError::BudgetExceeded {
            scope: AdmissionScope::Peer,
            ..
        })
    ));
    assert_eq!(second.usage().peer.connections.used, 1);
    assert_eq!(directory.global_usage().connections.used, 1);
    drop(held);
    let next = second
        .try_reserve(AdmissionResource::Connections, 1)
        .unwrap();
    assert_eq!(first.usage().peer.connections.used, 1);
    drop(next);
    assert_eq!(directory.global_usage().connections.used, 0);
}

#[tokio::test]
async fn shared_peer_directory_bounds_links_across_clients_and_preserves_global_exhaustion() {
    use mesh_transport::admission::{
        AdmissionBudgetDirectory, AdmissionError, AdmissionLimits, AdmissionResource,
        AdmissionScope,
    };

    let make_client = || {
        let endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap())
            .expect("bind a test client endpoint");
        PeerClient::new_with_pin_provider(
            endpoint,
            SharedPeerPins::empty(),
            PeerTransportLimits::default().spreading_over(4),
        )
        .expect("valid peer client limits")
    };
    let directory = Arc::new(
        AdmissionBudgetDirectory::new(
            AdmissionLimits::new(2, 2, 4, 8),
            AdmissionLimits::new(3, 3, 6, 12),
            4,
        )
        .unwrap(),
    );
    let first = make_client().with_admission_directory(Arc::clone(&directory));
    let second = make_client().with_admission_directory(Arc::clone(&directory));
    assert!(Arc::ptr_eq(&first.admission_directory(), &directory));
    assert!(Arc::ptr_eq(
        &first.clone().admission_directory(),
        &directory
    ));
    assert!(Arc::ptr_eq(&second.admission_directory(), &directory));
    let a = first.admission.budget_for("peer-a".to_owned()).unwrap();
    let same_a = second.admission.budget_for("peer-a".to_owned()).unwrap();
    let b = second.admission.budget_for("peer-b".to_owned()).unwrap();

    let a0 = a.try_reserve(AdmissionResource::Connections, 1).unwrap();
    let a1 = same_a
        .try_reserve(AdmissionResource::Connections, 1)
        .unwrap();
    assert!(matches!(
        a.try_reserve(AdmissionResource::Connections, 1),
        Err(AdmissionError::BudgetExceeded {
            scope: AdmissionScope::Peer,
            ..
        })
    ));
    let b0 = b.try_reserve(AdmissionResource::Connections, 1).unwrap();
    drop(a0);
    let replacement = same_a
        .try_reserve(AdmissionResource::Connections, 1)
        .unwrap();
    assert!(matches!(
        b.try_reserve(AdmissionResource::Connections, 1),
        Err(AdmissionError::BudgetExceeded {
            scope: AdmissionScope::Global,
            ..
        })
    ));

    assert_eq!(directory.global_usage().connections.used, 3);
    drop((a1, replacement, b0));
    assert_eq!(directory.global_usage().connections.used, 0);
}

#[test]
fn single_stream_default_refuses_the_sixty_fifth_waiter_without_leaking() {
    use mesh_transport::admission::{AdmissionError, AdmissionResource, AdmissionScope};

    let limits = PeerTransportLimits {
        max_streams_per_connection: 1,
        ..PeerTransportLimits::default()
    };
    let directory = limits.default_admission_directory().unwrap();
    let budget = directory.budget_for("peer".to_owned()).unwrap();
    let queue = AdmissionResource::QueuedWork;
    let waiting: Vec<_> = (0..64)
        .map(|_| budget.try_reserve(queue, 1).unwrap())
        .collect();
    assert!(matches!(
        budget.try_reserve(queue, 1),
        Err(AdmissionError::BudgetExceeded {
            scope: AdmissionScope::Peer,
            resource: AdmissionResource::QueuedWork,
            maximum: 64,
            ..
        })
    ));
    assert_eq!(budget.usage().peer.queued_work.high_water, 64);
    assert_eq!(budget.usage().global.queued_work.used, 64);
    drop(waiting);
    assert_eq!(budget.usage().peer.queued_work.used, 0);
    assert_eq!(budget.usage().global.queued_work.used, 0);
}

#[test]
fn default_admission_preserves_steady_and_spread_connection_ceilings() {
    use mesh_transport::admission::{AdmissionResource, AdmissionScope};

    for (limits, expected_connections) in [
        (PeerTransportLimits::default(), 2),
        (PeerTransportLimits::default().spreading_over(4), 4),
        (
            PeerTransportLimits {
                max_connections: 1,
                ..PeerTransportLimits::default()
            },
            1,
        ),
    ] {
        let directory = limits.default_admission_directory().unwrap();
        let budget = directory.budget_for("peer-a".to_owned()).unwrap();
        let mut admitted = Vec::new();
        for _ in 0..expected_connections {
            admitted.push(
                budget
                    .try_reserve(AdmissionResource::Connections, 1)
                    .unwrap(),
            );
        }
        assert!(matches!(
            budget.try_reserve(AdmissionResource::Connections, 1),
            Err(mesh_transport::admission::AdmissionError::BudgetExceeded {
                scope: AdmissionScope::Peer,
                ..
            })
        ));
        let usage = budget.usage();
        assert_eq!(usage.peer.connections.maximum, expected_connections);
        assert_eq!(
            usage.peer.active_streams.maximum,
            expected_connections * limits.max_streams_per_connection
        );
        assert_eq!(
            usage.peer.charged_bytes.maximum,
            expected_connections * limits.max_connection_body_bytes
        );
        drop(admitted);
    }
}

#[test]
fn bidirectional_default_preserves_each_directional_connection_ceiling() {
    let plain = PeerTransportLimits {
        max_connections: 4,
        max_streams_per_connection: 3,
        max_connection_body_bytes: 64,
        ..PeerTransportLimits::default()
    };
    let spread = plain.clone().spreading_over(4);

    for (limits, expected_peer_connections) in [(plain, 4), (spread, 8)] {
        let directory = limits.default_bidirectional_admission_directory().unwrap();
        let budget = directory.budget_for("relay-a".to_owned()).unwrap();
        let usage = budget.usage();

        assert_eq!(usage.peer.connections.maximum, expected_peer_connections);
        assert_eq!(usage.global.connections.maximum, 8);
        assert_eq!(
            usage.peer.active_streams.maximum,
            expected_peer_connections * limits.max_streams_per_connection
        );
        assert_eq!(
            usage.global.active_streams.maximum,
            8 * limits.max_streams_per_connection
        );
        assert_eq!(
            usage.peer.charged_bytes.maximum,
            expected_peer_connections * 64
        );
        assert_eq!(usage.global.charged_bytes.maximum, 8 * 64);
        assert_eq!(directory.max_peers(), limits.max_destinations);
    }
}

#[test]
fn default_inbound_directory_matches_existing_listener_capacity() {
    let limits = PeerTransportLimits {
        max_connections: 3,
        max_streams_per_connection: 2,
        max_connection_body_bytes: 10,
        ..PeerTransportLimits::default()
    };
    let directory = limits.default_inbound_admission_directory().unwrap();
    let peer = directory.budget_for("relay-a".to_owned()).unwrap();
    let usage = peer.usage();
    assert_eq!(usage.peer.connections.maximum, limits.max_connections);
    assert_eq!(
        usage.peer.active_streams.maximum,
        limits.max_connections * limits.max_streams_per_connection
    );
    assert_eq!(
        usage.global.charged_bytes.maximum,
        limits.max_connections * limits.max_connection_body_bytes
    );
    assert_eq!(directory.max_peers(), limits.max_connections);
}

fn peer_identity_for_node(node_id: &str) -> TlsIdentity {
    let key = rcgen::KeyPair::generate().expect("key");
    let mut params = rcgen::CertificateParams::default();
    params.subject_alt_names.push(rcgen::SanType::URI(
        format!("urn:agent-tunnel:peer:{node_id}")
            .try_into()
            .expect("peer role SAN"),
    ));
    let certificate = params.self_signed(&key).expect("certificate");
    crate::tls::parse_leaf_identity(std::slice::from_ref(certificate.der()))
        .expect("verified peer identity")
}

#[test]
fn inbound_admission_uses_the_stable_authenticated_node_id_across_certificate_rotation() {
    use mesh_transport::admission::{AdmissionBudgetDirectory, AdmissionLimits, AdmissionResource};

    let first = peer_identity_for_node("relay-a");
    let rotated = peer_identity_for_node("relay-a");
    assert_ne!(first.spki_sha256(), rotated.spki_sha256());

    let policy = |identity: &TlsIdentity, _: &Request<()>| identity.role().is_peer();
    let first_id = policy.admission_peer_id(&first).expect("member node ID");
    let rotated_id = policy.admission_peer_id(&rotated).expect("member node ID");
    assert_eq!(first_id, "relay-a");
    assert_eq!(rotated_id, first_id);

    let directory = AdmissionBudgetDirectory::new(
        AdmissionLimits::new(1, 2, 2, 8),
        AdmissionLimits::new(2, 4, 4, 16),
        2,
    )
    .unwrap();
    let old_certificate = directory.budget_for(first_id).unwrap();
    let new_certificate = directory.budget_for(rotated_id).unwrap();
    let held = old_certificate
        .try_reserve(AdmissionResource::Connections, 1)
        .unwrap();
    assert!(matches!(
        new_certificate.try_reserve(AdmissionResource::Connections, 1),
        Err(mesh_transport::admission::AdmissionError::BudgetExceeded {
            scope: mesh_transport::admission::AdmissionScope::Peer,
            ..
        })
    ));
    drop(held);
    assert_eq!(directory.global_usage().connections.used, 0);
}

#[test]
fn inbound_streams_saturate_per_peer_before_global_capacity_and_never_exceed_high_water() {
    use mesh_transport::admission::{
        AdmissionBudgetDirectory, AdmissionError, AdmissionLimits, AdmissionResource,
        AdmissionScope,
    };

    let directory = AdmissionBudgetDirectory::new(
        AdmissionLimits::new(2, 1, 1, 8),
        AdmissionLimits::new(2, 2, 2, 16),
        3,
    )
    .unwrap();
    let a = directory.budget_for("relay-a".to_owned()).unwrap();
    let b = directory.budget_for("relay-b".to_owned()).unwrap();
    // The global refusal needs a peer with spare capacity. Reusing a or b
    // here would only test the first (peer) check twice.
    let c = directory.budget_for("relay-c".to_owned()).unwrap();
    for resource in [
        AdmissionResource::ActiveStreams,
        AdmissionResource::QueuedWork,
    ] {
        let first = a.try_reserve(resource, 1).unwrap();
        assert_eq!(
            a.try_reserve(resource, 1).err(),
            Some(AdmissionError::BudgetExceeded {
                resource,
                scope: AdmissionScope::Peer,
                observed: 2,
                maximum: 1,
            })
        );
        let second = b.try_reserve(resource, 1).unwrap();
        assert_eq!(
            c.try_reserve(resource, 1).err(),
            Some(AdmissionError::BudgetExceeded {
                resource,
                scope: AdmissionScope::Global,
                observed: 3,
                maximum: 2,
            })
        );
        let sample = |scope: mesh_transport::admission::ScopeUsage| match resource {
            AdmissionResource::ActiveStreams => scope.active_streams,
            AdmissionResource::QueuedWork => scope.queued_work,
            _ => unreachable!(),
        };
        assert_eq!(sample(a.usage().peer).limit_hits, 1);
        assert_eq!(sample(c.usage().peer).used, 0);
        assert_eq!(sample(c.usage().peer).limit_hits, 0);
        assert_eq!(sample(directory.global_usage()).limit_hits, 1);
        assert_eq!(sample(directory.global_usage()).used, 2);
        drop(first);
        let replacement = c.try_reserve(resource, 1).unwrap();
        for budget in [&a, &b, &c] {
            assert_eq!(sample(budget.usage().peer).high_water, 1);
        }
        assert_eq!(sample(directory.global_usage()).high_water, 2);
        drop((second, replacement));
        assert_eq!(sample(directory.global_usage()).used, 0);
    }
}

#[test]
fn inbound_shared_byte_refusal_rolls_back_peer_reservation() {
    use mesh_transport::admission::{AdmissionBudgetDirectory, AdmissionLimits};

    let directory = AdmissionBudgetDirectory::new(
        AdmissionLimits::new(1, 1, 1, 8),
        AdmissionLimits::new(1, 1, 1, 3),
        1,
    )
    .unwrap();
    let admission = directory.budget_for("relay-a".to_owned()).unwrap();
    let body = mesh_http::BodyBudget::new_with_shared_bytes(
        Arc::new(AtomicUsize::new(0)),
        8,
        8,
        8,
        Some(admission.shared_byte_budget()),
    );

    assert!(matches!(
        body.reserve(4),
        Err(mesh_http::LimitExceeded::Body {
            observed: 4,
            maximum: 3,
        })
    ));
    let usage = admission.usage();
    assert_eq!(usage.peer.charged_bytes.used, 0);
    assert_eq!(usage.global.charged_bytes.used, 0);
    assert_eq!(usage.peer.charged_bytes.high_water, 4);
    assert_eq!(usage.global.charged_bytes.high_water, 0);
    let error = PeerTransportError::from(mesh_http::LimitExceeded::Body {
        observed: 4,
        maximum: 3,
    });
    assert!(matches!(
        error,
        PeerTransportError::BodyTooLarge {
            observed: 4,
            maximum: 3,
        }
    ));
}

#[test]
fn inbound_h3_and_tcp_body_budgets_share_peer_and_global_retained_bytes() {
    use mesh_transport::admission::{AdmissionBudgetDirectory, AdmissionLimits};

    let directory = AdmissionBudgetDirectory::new(
        AdmissionLimits::new(2, 4, 4, 4),
        AdmissionLimits::new(4, 8, 8, 5),
        4,
    )
    .unwrap();
    let a_h3_admission = directory.budget_for("relay-a".to_owned()).unwrap();
    let a_tcp_admission = directory.budget_for("relay-a".to_owned()).unwrap();
    let b_admission = directory.budget_for("relay-b".to_owned()).unwrap();
    let h3 = mesh_http::BodyBudget::new_with_shared_bytes(
        Arc::new(AtomicUsize::new(0)),
        8,
        8,
        8,
        Some(a_h3_admission.shared_byte_budget()),
    );
    let tcp = mesh_http::BodyBudget::new_with_shared_bytes(
        Arc::new(AtomicUsize::new(0)),
        8,
        8,
        8,
        Some(a_tcp_admission.shared_byte_budget()),
    );
    let other_peer = mesh_http::BodyBudget::new_with_shared_bytes(
        Arc::new(AtomicUsize::new(0)),
        8,
        8,
        8,
        Some(b_admission.shared_byte_budget()),
    );

    let retained_send = h3.reserve(3).unwrap();
    assert!(matches!(
        tcp.reserve(2),
        Err(mesh_http::LimitExceeded::Body {
            observed: 5,
            maximum: 4,
        })
    ));
    assert!(matches!(
        other_peer.reserve(3),
        Err(mesh_http::LimitExceeded::Body {
            observed: 6,
            maximum: 5,
        })
    ));
    assert_eq!(directory.global_usage().charged_bytes.used, 3);
    assert_eq!(a_h3_admission.usage().peer.charged_bytes.limit_hits, 1);
    assert_eq!(directory.global_usage().charged_bytes.limit_hits, 1);
    drop(retained_send);

    let retained_receive = other_peer
        .receive(bytes::Bytes::from_static(b"xyz"))
        .unwrap();
    let retained_clone = retained_receive.clone();
    drop(retained_receive);
    assert_eq!(directory.global_usage().charged_bytes.used, 3);
    drop(retained_clone);
    assert_eq!(directory.global_usage().charged_bytes.used, 0);
    for usage in [a_h3_admission.usage(), b_admission.usage()] {
        assert!(usage.peer.charged_bytes.high_water <= usage.peer.charged_bytes.maximum);
        assert!(usage.global.charged_bytes.high_water <= usage.global.charged_bytes.maximum);
    }
}

#[test]
fn connection_shutdown_reclaims_stream_and_connection_but_retained_chunks_keep_byte_charge() {
    use mesh_transport::admission::{AdmissionBudgetDirectory, AdmissionLimits, AdmissionResource};
    use mesh_transport::flow::StreamLease;

    let directory = AdmissionBudgetDirectory::new(
        AdmissionLimits::new(1, 1, 1, 8),
        AdmissionLimits::new(1, 1, 1, 8),
        1,
    )
    .unwrap();
    let admission = directory.budget_for("relay-a".to_owned()).unwrap();
    let handshake = directory
        .try_reserve_global(AdmissionResource::Connections, 1)
        .unwrap();
    let connection = admission.bind_global_reservation(handshake).unwrap();
    let stream = admission
        .try_reserve(AdmissionResource::ActiveStreams, 1)
        .unwrap();
    let places = Arc::new(Semaphore::new(1));
    let (send, recv) = StreamLease::pair_with_admission(
        places.clone().try_acquire_owned().unwrap(),
        Arc::new(AtomicUsize::new(0)),
        8,
        8,
        8,
        stream,
    );
    let retained = recv
        .receive(bytes::Bytes::from_static(b"held"))
        .expect("body charge");

    drop((connection, send, recv));
    assert_eq!(places.available_permits(), 1);
    assert_eq!(admission.usage().peer.connections.used, 0);
    assert_eq!(admission.usage().peer.active_streams.used, 0);
    assert_eq!(admission.usage().global.charged_bytes.used, 4);
    drop(retained);
    assert_eq!(admission.usage().peer.charged_bytes.used, 0);
    assert_eq!(admission.usage().global.charged_bytes.used, 0);
}

/// The bounds that the relay's limits give the pool, and what a caller learns
/// when the pool refuses.
#[test]
fn the_pool_keeps_the_relays_bounds_and_errors() {
    use mesh_transport::pool::PoolError;
    let one = PeerTransportLimits::default();
    let pool = one.pool();
    assert_eq!(pool.max_links, one.max_connections);
    assert_eq!(pool.max_destinations, one.max_destinations);
    assert_eq!(pool.max_draining, MAX_ROTATION_DRAINING_CONNECTIONS);
    assert!(!pool.spread && pool.validate().is_ok());
    let pool = one.spreading_over(64).pool();
    assert_eq!((pool.max_links, pool.max_destinations), (64, 64));
    assert_eq!((pool.reserved_links, pool.max_draining), (8, 4));
    assert!(pool.spread && pool.validate().is_ok());
    // Few links leave nothing for successors: superseded ones stay in use.
    let few = PeerTransportLimits::default().spreading_over(1).pool();
    assert_eq!((few.reserved_links, few.max_draining), (0, 0));
    assert!(few.validate().is_ok());

    let said = |error: PoolError| PeerTransportError::from(error).to_string();
    assert_eq!(
        said(PoolError::Capacity),
        PeerTransportError::Capacity.to_string()
    );
    assert_eq!(
        said(PoolError::Timeout),
        PeerTransportError::Timeout.to_string()
    );
    assert_eq!(
        said(PoolError::Cancelled),
        PeerTransportError::Cancelled.to_string()
    );
    assert_eq!(
        said(PoolError::LinkClosed),
        "peer connection failed: peer connection is closed"
    );
}

#[tokio::test]
async fn dialling_with_no_published_pins_is_its_own_typed_refusal() {
    // M7-C83.  An empty pin snapshot means the caller's membership
    // coordinator currently publishes no trust evidence at all.  The dial
    // is refused before a socket is opened or a certificate examined, so
    // it must not share a variant with a peer that *was* dialled and
    // failed its SPKI check: a caller that cannot tell them apart has to
    // report the first as `unknown` too, and deny a safe request the
    // retry it is entitled to.
    let endpoint =
        quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).expect("bind a client endpoint");
    let client = PeerClient::new_with_pin_provider(
        endpoint,
        SharedPeerPins::empty(),
        PeerTransportLimits::default(),
    )
    .expect("client with fail-closed pins");
    let destination = PeerDestination::new("127.0.0.1:1".parse().unwrap(), "peer.test");
    assert!(matches!(
        client.connect(destination).await,
        Err(PeerTransportError::PinsUnavailable)
    ));
}

#[test]
fn spreading_needs_room_for_both_requests_and_the_probe() {
    let one = PeerTransportLimits {
        max_streams_per_connection: 1,
        ..PeerTransportLimits::default()
    };
    assert!(one.validate().is_ok());
    for links in [1, 8] {
        let mut spread = one.clone().spreading_over(links);
        assert!(matches!(
            spread.validate(),
            Err(PeerTransportError::InvalidLimits)
        ));
        spread.max_streams_per_connection = 2;
        assert!(spread.validate().is_ok());
    }
}

#[test]
fn limits_are_explicit_and_bounded() {
    let defaults = PeerTransportLimits::default();
    assert!(defaults.validate().is_ok());
    assert_eq!(defaults.idle_timeout, DEFAULT_PEER_IDLE_TIMEOUT);
    assert_eq!(defaults.drain_timeout, DEFAULT_PEER_DRAIN_TIMEOUT);
    assert_eq!(
        defaults
            .clone()
            .with_timeouts(Duration::from_secs(7), Duration::from_secs(3))
            .unwrap()
            .idle_timeout,
        Duration::from_secs(7)
    );
    assert!(matches!(
        defaults.with_timeouts(Duration::ZERO, Duration::from_secs(3)),
        Err(PeerTransportError::InvalidLimits)
    ));
    assert!(matches!(
        PeerTransportLimits::new(
            0,
            1,
            1,
            1,
            1,
            1,
            1,
            Duration::from_secs(1),
            Duration::from_secs(1)
        ),
        Err(PeerTransportError::InvalidLimits)
    ));
    assert!(matches!(
        PeerBodyChunk::new(Bytes::from(vec![0; DEFAULT_PEER_BODY_CHUNK_BYTES + 1])),
        Err(PeerTransportError::ChunkTooLarge { .. })
    ));
}

#[test]
fn body_budget_rejects_stream_and_connection_limits() {
    let budget = BodyBudget::new(Arc::new(AtomicUsize::new(0)), 4, 8, 4);
    let held = budget.reserve(4).unwrap();
    assert!(matches!(
        budget.reserve(1).map_err(PeerTransportError::from),
        Err(PeerTransportError::BodyTooLarge { maximum: 4, .. })
    ));
    drop(held);
    assert_eq!(budget.stream_bytes(), 0);
    assert_eq!(budget.connection_bytes(), 0);
}

#[test]
fn body_budget_retained_chunks_saturate_and_connection_failure_rolls_back() {
    let connection_bytes = Arc::new(AtomicUsize::new(0));
    let budget = BodyBudget::new(connection_bytes.clone(), 8, 8, 8);
    let retained = PeerBodyChunk(budget.receive(Bytes::from_static(b"1234")).unwrap());
    let retained_clone = retained.clone();
    assert_eq!(budget.stream_bytes(), 4);
    assert_eq!(connection_bytes.load(Ordering::Acquire), 4);
    assert!(matches!(
        budget.reserve(5).map_err(PeerTransportError::from),
        Err(PeerTransportError::BodyTooLarge { maximum: 8, .. })
    ));
    drop(retained);
    assert_eq!(budget.stream_bytes(), 4);
    drop(retained_clone);
    assert_eq!(budget.stream_bytes(), 0);
    assert_eq!(connection_bytes.load(Ordering::Acquire), 0);

    let budget = BodyBudget::new(Arc::new(AtomicUsize::new(0)), 8, 4, 8);
    let held = budget.reserve(4).unwrap();
    assert!(matches!(
        budget.reserve(4).map_err(PeerTransportError::from),
        Err(PeerTransportError::BodyTooLarge { maximum: 4, .. })
    ));
    assert_eq!(budget.stream_bytes(), 4);
    assert_eq!(budget.connection_bytes(), 4);
    drop(held);
    assert_eq!(budget.stream_bytes(), 0);
    assert_eq!(budget.connection_bytes(), 0);
}

#[test]
fn body_budget_allows_repeated_transfers_after_each_write_releases() {
    let budget = BodyBudget::new(Arc::new(AtomicUsize::new(0)), 4, 4, 4);
    // The byte ceilings are in-flight bounds, not a lifetime transfer
    // quota: completed writes release their charge and a long-lived H3
    // stream can keep transferring bounded chunks.
    for _ in 0..256 {
        let charge = budget.reserve(4).unwrap();
        drop(charge);
    }
    assert_eq!(budget.stream_bytes(), 0);
    assert_eq!(budget.connection_bytes(), 0);
}

#[test]
fn full_rotation_sets_fit_and_oversize_updates_preserve_the_previous_set() {
    let pin = |n: u32| {
        let mut bytes = [0; 32];
        bytes[..4].copy_from_slice(&n.to_be_bytes());
        crate::SpkiSha256::from_bytes(bytes)
    };
    let shared = SharedPeerPins::empty();
    shared.replace((0..2048).rev().map(pin)).unwrap();
    let active = shared.snapshot();
    assert_eq!(active.len(), 2048);
    assert!(active.contains(pin(0)) && active.contains(pin(2047)));
    assert!(!active.contains(pin(2048)));
    let excessive = ApprovedPeerPins::new((0..2049).map(pin)).unwrap();
    for result in [
        shared.replace((0..2049).map(pin)),
        shared.replace_approved(excessive.clone()),
        SharedPeerPins::new(excessive).map(drop),
    ] {
        assert!(matches!(
            result,
            Err(PeerTransportError::TooManyPeerPins {
                observed: 2049,
                maximum: 2048
            })
        ));
        assert_eq!(shared.snapshot(), active);
    }
}

#[test]
fn dynamic_pin_snapshots_are_bounded_and_fail_closed() {
    let first = crate::SpkiSha256::from_bytes([1; 32]);
    let second = crate::SpkiSha256::from_bytes([2; 32]);
    let approved = ApprovedPeerPins::new([first, second]).unwrap();
    let shared = SharedPeerPins::new(approved).unwrap();
    let initial = shared.snapshot();
    assert_eq!(initial.len(), 2);
    assert!(initial.contains(first));
    assert_eq!(initial.revision(), 0);

    shared.replace(std::iter::empty()).unwrap();
    let revoked = shared.snapshot();
    assert!(revoked.is_empty());
    assert!(!revoked.contains(first));
    assert_eq!(revoked.revision(), 1);

    shared
        .replace_approved(ApprovedPeerPins::default())
        .unwrap();
    assert!(shared.snapshot().is_empty());
    assert_eq!(shared.snapshot().len(), 0);

    let too_many =
        (0..=MAX_DYNAMIC_PEER_PINS).map(|value| crate::SpkiSha256::from_bytes([value as u8; 32]));
    assert!(matches!(
        shared.replace(too_many),
        Err(PeerTransportError::TooManyPeerPins { .. })
    ));
    assert!(shared.snapshot().is_empty());
}

#[tokio::test]
async fn checkout_deadline_is_absolute_and_cancellation_wakes_waiters() {
    let cancel = CancellationToken::new();
    let deadline = Instant::now() + Duration::from_millis(35);
    with_checkout_deadline(
        &cancel,
        deadline,
        tokio::time::sleep(Duration::from_millis(10)),
    )
    .await
    .unwrap();
    assert!(matches!(
        with_checkout_deadline(
            &cancel,
            deadline,
            tokio::time::sleep(Duration::from_millis(50)),
        )
        .await,
        Err(PeerTransportError::Timeout)
    ));

    cancel.cancel();
    assert!(matches!(
        with_checkout_deadline(
            &cancel,
            Instant::now() + Duration::from_secs(1),
            tokio::time::sleep(Duration::from_secs(1)),
        )
        .await,
        Err(PeerTransportError::Cancelled)
    ));
}

#[tokio::test]
async fn connection_tasks_join_once_and_answer_later_requests_at_once() {
    let (finish_driver, driver_may_finish) = oneshot::channel::<()>();
    let driver = tokio::spawn(async move {
        let _ = driver_may_finish.await;
        Err(PeerTransportError::PolicyRejected)
    });
    let pin_watcher = tokio::spawn(async {});
    let tasks = ConnectionTasks::new(driver, pin_watcher);
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut first = std::pin::pin!(tasks.join(deadline));
    assert!(futures_util::poll!(&mut first).is_pending());
    assert!(matches!(
        futures_util::poll!(std::pin::pin!(tasks.join(deadline))),
        std::task::Poll::Ready(Ok(()))
    ));

    finish_driver.send(()).unwrap();
    assert!(matches!(
        first.await,
        Err(PeerTransportError::PolicyRejected)
    ));
    tasks.join(deadline).await.unwrap();
}

fn stalled_connection_tasks() -> (
    ConnectionTasks,
    oneshot::Receiver<()>,
    oneshot::Receiver<()>,
) {
    let (driver_alive, driver_gone) = oneshot::channel::<()>();
    let (watcher_alive, watcher_gone) = oneshot::channel::<()>();
    let driver = tokio::spawn(async move {
        let _alive = driver_alive;
        std::future::pending::<Result<(), PeerTransportError>>().await
    });
    let pin_watcher = tokio::spawn(async move {
        let _alive = watcher_alive;
        std::future::pending::<()>().await
    });
    (
        ConnectionTasks::new(driver, pin_watcher),
        driver_gone,
        watcher_gone,
    )
}

#[tokio::test(start_paused = true)]
async fn cancelled_connection_join_still_aborts_both_tasks_at_the_original_deadline() {
    let (tasks, mut driver_gone, mut watcher_gone) = stalled_connection_tasks();
    let deadline = Instant::now() + Duration::from_secs(5);
    {
        let mut first = std::pin::pin!(tasks.join(deadline));
        assert!(futures_util::poll!(&mut first).is_pending());
    }
    tasks
        .join(deadline + Duration::from_secs(10))
        .await
        .unwrap();
    drop(tasks);
    tokio::time::advance(Duration::from_secs(4)).await;
    assert!(futures_util::poll!(&mut driver_gone).is_pending());
    assert!(futures_util::poll!(&mut watcher_gone).is_pending());
    timeout(Duration::from_secs(2), async {
        driver_gone.await.unwrap_err();
        watcher_gone.await.unwrap_err();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn connection_tasks_abort_unjoined_tasks_when_the_connection_is_dropped() {
    let (tasks, driver_gone, watcher_gone) = stalled_connection_tasks();
    drop(tasks);
    assert!(matches!(
        timeout(Duration::from_secs(5), driver_gone).await,
        Ok(Err(_))
    ));
    assert!(matches!(
        timeout(Duration::from_secs(5), watcher_gone).await,
        Ok(Err(_))
    ));
}

#[tokio::test]
async fn rejected_handshake_waiting_to_be_joined_does_not_fail_planned_shutdown() {
    use tokio::io::AsyncWriteExt;
    use tokio::net::{TcpListener, TcpStream};

    let tls = rustls::ServerConfig::builder_with_provider(
        rustls::crypto::aws_lc_rs::default_provider().into(),
    )
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_cert_resolver(Arc::new(rustls::server::ResolvesServerCertUsingSni::new()));
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listener = PeerTcpListener::new(socket, tls, &[PeerCarrier::Http2]);
    // During a rolling change a peer probes HTTP/1 before falling back to H2.
    // Let the rejected probe finish, then give its result to the planned drain
    // before the steady-state listener can collect it.
    let mut probe = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    probe.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
    let incoming = server::Incoming::Tcp(listener.accept().await.unwrap());
    let mut tasks = JoinSet::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    let (ready, done) = tokio::sync::oneshot::channel();
    tasks.spawn(async move {
        let result = incoming
            .establish_until(&PeerTransportLimits::default(), deadline)
            .await;
        ready.send(()).unwrap();
        assert!(result?.is_none(), "a disabled carrier was admitted");
        Ok(())
    });
    tokio::time::timeout_at(deadline, done)
        .await
        .unwrap()
        .unwrap();
    let mut error = None;
    let outcome = server::drain_planned_connections(&mut tasks, deadline, &mut error).await;
    assert_eq!(outcome, DrainOutcome::Joined);
    assert!(tasks.is_empty());
    assert!(
        error.is_none(),
        "a failed probe escaped its handshake: {error:?}"
    );
}

#[tokio::test]
async fn planned_shutdown_still_reports_established_connection_failures() {
    let mut tasks = JoinSet::new();
    tasks.spawn(async { Err(PeerTransportError::Timeout) });
    let mut error = None;
    let outcome = server::drain_planned_connections(
        &mut tasks,
        Instant::now() + Duration::from_secs(5),
        &mut error,
    )
    .await;
    assert_eq!(outcome, DrainOutcome::Joined);
    assert!(matches!(error, Some(PeerTransportError::Timeout)));
}

#[tokio::test]
async fn peer_shutdown_uses_one_shared_drain_deadline() {
    let mut tasks = JoinSet::new();
    tasks.spawn(async {
        tokio::time::sleep(Duration::from_secs(60)).await;
        Ok(())
    });
    let started = Instant::now();
    let mut first_error = None;
    let _ = drain_peer_tasks(
        &mut tasks,
        started + Duration::from_millis(25),
        true,
        &mut first_error,
        "test-drain",
    )
    .await;
    assert!(started.elapsed() < Duration::from_secs(1));
    assert!(tasks.is_empty());
    assert!(first_error.is_none());
}

#[test]
fn planned_admission_gate_preserves_preboundary_and_rejects_postboundary() {
    let planned = PlannedDrainSignal::new();
    let preadmitted = planned.begin_admission();
    planned.close_admission();

    assert!(preadmitted);
    assert!(!planned.begin_admission());
}

#[test]
fn planned_drain_phase_transition_table() {
    use PlannedDrainEvent::{BeginDrain, CloseAdmission};
    use PlannedDrainPhase::{AdmissionClosed, Draining, Serving};
    let deadline = Instant::now() + Duration::from_secs(30);
    let later = deadline + Duration::from_secs(1);
    assert_eq!(Serving.on_event(CloseAdmission), Ok(AdmissionClosed));
    assert_eq!(
        AdmissionClosed.on_event(BeginDrain(deadline)),
        Ok(Draining(deadline))
    );
    // The drain cannot begin before admission is closed, admission
    // cannot close twice, and a begun drain keeps its deadline.
    for (phase, event) in [
        (Serving, BeginDrain(deadline)),
        (AdmissionClosed, CloseAdmission),
        (Draining(deadline), CloseAdmission),
        (Draining(deadline), BeginDrain(later)),
    ] {
        assert_eq!(phase.on_event(event), Err(IllegalPlannedDrainEvent));
    }
}

#[tokio::test]
async fn planned_drain_signal_publishes_the_deadline_with_the_drain() {
    let planned = PlannedDrainSignal::new();
    let deadline = Instant::now() + Duration::from_secs(30);
    assert_eq!(planned.draining_deadline(), None);
    assert_eq!(
        planned.on_event(PlannedDrainEvent::BeginDrain(deadline)),
        Err(IllegalPlannedDrainEvent)
    );
    assert!(planned.begin_admission() && !planned.is_draining());

    let observer = planned.clone();
    let observed = tokio::spawn(async move {
        observer.draining().await;
        observer.draining_deadline()
    });
    planned.close_admission();
    assert!(planned.admission_closed() && !planned.is_draining());
    planned.begin_drain(deadline);
    // Whoever observes the drain reads its deadline with it.
    assert_eq!(observed.await.unwrap(), Some(deadline));
    planned.begin_drain(deadline + Duration::from_secs(1));
    assert_eq!(planned.draining_deadline(), Some(deadline));
}

#[tokio::test(start_paused = true)]
async fn checkout_race_deadline_returns_a_queued_grant_to_the_next_waiter() {
    let places = Arc::new(Semaphore::new(1));
    let held = places.clone().try_acquire_owned().unwrap();
    let end = Instant::now() + Duration::from_secs(1);
    let checkout = |deadline| {
        mesh_transport::flow::acquire_stream_before(&places, deadline, std::future::pending, || {
            PeerTransportError::Capacity
        })
    };
    let mut first = std::pin::pin!(checkout(end));
    let mut next = std::pin::pin!(checkout(end + Duration::from_secs(1)));
    assert!(futures_util::poll!(&mut first).is_pending());
    assert!(futures_util::poll!(&mut next).is_pending());
    // The semaphore assigns the place before the first task runs again.
    // The deadline is absolute, even if a timer and a grant are both ready.
    tokio::time::advance(Duration::from_secs(1)).await;
    drop(held);
    assert!(matches!(first.await, Err(PeerTransportError::Capacity)));
    let next = next.await.unwrap();
    assert_eq!(places.available_permits(), 0);
    drop(next);
    assert_eq!(places.available_permits(), 1);
}

#[tokio::test(start_paused = true)]
async fn checkout_race_expired_dispatch_does_not_poll_the_sender_again() {
    let cancel = CancellationToken::new();
    let end = Instant::now() + Duration::from_secs(1);
    let polls = std::cell::Cell::new(0);
    let dispatch = std::future::poll_fn(|_| {
        polls.set(polls.get() + 1);
        if polls.get() == 1 {
            std::task::Poll::Pending
        } else {
            std::task::Poll::Ready(())
        }
    });
    let mut task = std::pin::pin!(with_checkout_deadline(&cancel, end, dispatch));
    assert!(futures_util::poll!(&mut task).is_pending());
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(matches!(task.await, Err(PeerTransportError::Timeout)));
    assert_eq!(polls.get(), 1);
    let expired = with_checkout_deadline(&cancel, end, async {
        panic!("dispatched after expiration");
    });
    assert!(matches!(expired.await, Err(PeerTransportError::Timeout)));
}

#[tokio::test]
async fn checkout_race_terminal_close_between_stop_and_grant_returns_one_place() {
    let places = Arc::new(Semaphore::new(2));
    let live = places.clone().try_acquire_owned().unwrap();
    let returning = places.clone().try_acquire_owned().unwrap();
    let local = CancellationToken::new();
    let ended = CancellationToken::new();
    let grant = mesh_transport::flow::acquire_stream_before(
        &places,
        Instant::now() + Duration::from_secs(5),
        || async {
            // The TCP driver signals its own end independently of local
            // cancellation. Inject that end just after the pending poll.
            let mut stopped = std::pin::pin!(ended.cancelled());
            assert!(futures_util::poll!(&mut stopped).is_pending());
            ended.cancel();
            drop(returning);
            std::future::pending::<PeerTransportError>().await
        },
        || PeerTransportError::Capacity,
    )
    .await;
    assert!(grant.is_ok());
    assert_eq!(places.available_permits(), 0);
    assert!(ended.is_cancelled() && !local.is_cancelled());
    assert!(matches!(
        after_stream_wait(
            ClientConnectionPhase::Live,
            &local,
            || ended.is_cancelled(),
            grant
        ),
        Err(PeerTransportError::Quic(_))
    ));
    assert_eq!(places.available_permits(), 1);
    drop(live);
    assert_eq!(places.available_permits(), 2);
}

#[tokio::test]
async fn a_goaway_between_stop_and_grant_returns_only_the_queued_permit() {
    let permits = Arc::new(Semaphore::new(2));
    let held = permits.clone().try_acquire_owned().unwrap();
    let returning = permits.clone().try_acquire_owned().unwrap();
    let local = CancellationToken::new();
    let published = Arc::new(ClientConnectionEvents::default());
    let grant = mesh_transport::flow::acquire_stream_before(
        &permits,
        Instant::now() + Duration::from_secs(5),
        || async {
            // A different thread can deliver this announcement after
            // the stop check but before the next acquisition poll.
            drop(returning);
            publish_client_connection_event(&published, ClientConnectionEvent::RemoteGoAway);
            std::future::pending::<PeerTransportError>().await
        },
        || PeerTransportError::Capacity,
    )
    .await;
    assert!(grant.is_ok());
    assert_eq!(permits.available_permits(), 0);
    let phase = published.current();
    assert!(matches!(
        after_stream_wait(phase, &local, || true, grant),
        Err(PeerTransportError::GoAway)
    ));
    assert_eq!(permits.available_permits(), 1);
    assert!(matches!(
        after_stream_wait::<()>(phase, &local, || true, Err(PeerTransportError::Capacity)),
        Err(PeerTransportError::GoAway)
    ));
    local.cancel();
    assert!(matches!(
        after_stream_wait::<()>(phase, &local, || true, Err(PeerTransportError::Capacity)),
        Err(PeerTransportError::Cancelled)
    ));
    drop(held);
    assert_eq!(permits.available_permits(), 2);
}

#[tokio::test]
async fn queued_cancellation_racing_a_grant_wins_with_or_without_goaway() {
    for concurrent_goaway in [false, true] {
        let permits = Arc::new(Semaphore::new(2));
        let held = permits.clone().try_acquire_owned().unwrap();
        let returning = permits.clone().try_acquire_owned().unwrap();
        let local = CancellationToken::new();
        let published = ClientConnectionEvents::default();
        let grant = mesh_transport::flow::acquire_stream_before(
            &permits,
            Instant::now() + Duration::from_secs(5),
            || async {
                // Both stop branches went pending. Inject a cancellation
                // and a returned permit before polling the checkout.
                let mut stop = std::pin::pin!(local.cancelled());
                let mut remote = std::pin::pin!(remote_goaway_observed(&published));
                assert!(futures_util::poll!(&mut stop).is_pending());
                assert!(futures_util::poll!(&mut remote).is_pending());
                local.cancel();
                if concurrent_goaway {
                    publish_client_connection_event(
                        &published,
                        ClientConnectionEvent::RemoteGoAway,
                    );
                }
                drop(returning);
                std::future::pending::<PeerTransportError>().await
            },
            || PeerTransportError::Capacity,
        )
        .await;
        assert!(grant.is_ok());
        assert_eq!(permits.available_permits(), 0);
        let phase = published.current();
        assert_eq!(phase.remote_goaway(), concurrent_goaway);
        assert!(matches!(
            after_stream_wait(phase, &local, || true, grant),
            Err(PeerTransportError::Cancelled)
        ));
        assert_eq!(permits.available_permits(), 1);
        assert!(matches!(
            after_stream_wait::<()>(phase, &local, || true, Err(PeerTransportError::Capacity)),
            Err(PeerTransportError::Cancelled)
        ));
        drop(held);
        assert_eq!(permits.available_permits(), 2);
    }
}

#[test]
fn published_close_beats_a_queued_deadline_before_token_cancellation() {
    let local = CancellationToken::new();
    for cause in [LocalCloseCause::Shutdown, LocalCloseCause::IdentityRetired] {
        for remote_goaway in [false, true] {
            let phase = ClientConnectionPhase::Closed {
                cause,
                remote_goaway,
            };
            assert!(matches!(
                after_stream_wait::<()>(phase, &local, || true, Err(PeerTransportError::Capacity)),
                Err(PeerTransportError::Cancelled)
            ));
        }
    }
}

#[tokio::test]
async fn goaway_registration_survives_cancellation_and_late_waiters() {
    let state = ClientConnectionEvents::default();
    let wait = || async {
        let _waiting = state.register_h2_wait();
        remote_goaway_observed(&state).await;
    };
    let mut active = std::pin::pin!(wait());
    assert!(futures_util::poll!(&mut active).is_pending());
    {
        let mut cancelled = std::pin::pin!(wait());
        assert!(futures_util::poll!(&mut cancelled).is_pending());
        assert_eq!(state.waiting_h2.load(Ordering::Relaxed), 2);
    }
    assert_eq!(state.waiting_h2.load(Ordering::Relaxed), 1);
    assert!(publish_client_connection_event(
        &state,
        ClientConnectionEvent::RemoteGoAway
    ));
    assert!(futures_util::poll!(&mut active).is_ready());
    let mut late = std::pin::pin!(wait());
    assert!(futures_util::poll!(&mut late).is_ready());
    assert_eq!(state.waiting_h2.load(Ordering::Relaxed), 0);
}

#[test]
fn client_connection_phase_transition_table() {
    use ClientConnectionEvent::{IdentityRetired, RemoteGoAway, Shutdown};
    use ClientConnectionPhase::{Closed, Live};
    let closed = |cause, remote_goaway| Closed {
        cause,
        remote_goaway,
    };
    let goaway = ClientConnectionPhase::RemoteGoAway;
    let shutdown = LocalCloseCause::Shutdown;
    let retired = LocalCloseCause::IdentityRetired;
    for (phase, event, next) in [
        (Live, RemoteGoAway, Some(goaway)),
        (Live, Shutdown, Some(closed(shutdown, false))),
        (Live, IdentityRetired, Some(closed(retired, false))),
        (goaway, RemoteGoAway, None),
        (goaway, Shutdown, Some(closed(shutdown, true))),
        (goaway, IdentityRetired, Some(closed(retired, true))),
        (
            closed(shutdown, false),
            RemoteGoAway,
            Some(closed(shutdown, true)),
        ),
        (closed(shutdown, true), RemoteGoAway, None),
        (closed(shutdown, false), Shutdown, None),
        (
            closed(shutdown, true),
            IdentityRetired,
            Some(closed(retired, true)),
        ),
        (
            closed(retired, false),
            RemoteGoAway,
            Some(closed(retired, true)),
        ),
        // A shutdown never demotes a retirement, and nothing reopens.
        (closed(retired, false), Shutdown, None),
        (closed(retired, true), IdentityRetired, None),
    ] {
        let state = ClientConnectionEvents::default();
        if phase.remote_goaway() {
            assert!(publish_client_connection_event(&state, RemoteGoAway));
        }
        if let Closed { cause, .. } = phase {
            let close = match cause {
                LocalCloseCause::Shutdown => Shutdown,
                LocalCloseCause::IdentityRetired => IdentityRetired,
            };
            assert!(publish_client_connection_event(&state, close));
        }
        assert_eq!(state.current(), phase);
        assert_eq!(
            publish_client_connection_event(&state, event),
            next.is_some()
        );
        assert_eq!(
            state.current(),
            next.unwrap_or(phase),
            "{phase:?} + {event:?}"
        );
    }
    assert!(!Live.remote_goaway() && !Live.identity_retired());
    assert!(goaway.remote_goaway() && !goaway.identity_retired());
    assert!(closed(shutdown, true).remote_goaway());
    assert!(!closed(shutdown, true).identity_retired());
    assert!(closed(retired, false).identity_retired());
    assert!(!closed(retired, false).remote_goaway());

    let published = ClientConnectionEvents::default();
    assert!(publish_client_connection_event(&published, RemoteGoAway));
    assert!(!publish_client_connection_event(&published, RemoteGoAway));
    assert!(publish_client_connection_event(&published, IdentityRetired));
    assert_eq!(published.current(), closed(retired, true));
}

fn drained(events: &[DrainEvent]) -> PeerConnectionDrain {
    events
        .iter()
        .fold(PeerConnectionDrain::Serving, |state, event| {
            state
                .on_event(*event)
                .unwrap_or_else(|_| panic!("{state:?} refused {event:?}"))
        })
}

fn report(goaway: bool, streams: bool, close: bool, incomplete: bool) -> DrainReport {
    DrainReport {
        planned_goaway_sent: goaway,
        forced_stream_cancellation: streams,
        forced_connection_close: close,
        drain_join_incomplete: incomplete,
    }
}

#[test]
fn peer_connection_drain_reports_each_route() {
    use DrainEvent as Event;
    use DrainOutcome::{Forced, Incomplete, Joined};
    let planned = [Event::PlannedRequested, Event::GoAwaySent];
    // The planned drain in order: GOAWAY is reported as soon as it is
    // written, and nothing is forced.
    assert_eq!(
        drained(&[Event::PlannedRequested]).report(),
        DrainReport::default()
    );
    assert_eq!(
        drained(&planned).report(),
        report(true, false, false, false)
    );
    let clean = [
        Event::PlannedRequested,
        Event::GoAwaySent,
        Event::H3Complete,
        Event::StreamsReturned,
        Event::TasksJoined(Joined),
    ];
    assert_eq!(drained(&clean).report(), report(true, false, false, false));
    assert_eq!(
        drained(&clean)
            .on_event(Event::PinWatcherAbandoned)
            .unwrap()
            .report(),
        report(true, false, false, true)
    );

    // Cut short: what was forced is reported once the tasks are joined.
    for (cut, joined, expected) in [
        (
            Event::GoAwayFailed,
            Joined,
            report(false, false, false, false),
        ),
        (
            Event::GoAwayFailed,
            Forced,
            report(false, true, true, false),
        ),
        (
            Event::GoAwayDeadline,
            Joined,
            report(false, false, true, false),
        ),
        (
            Event::GoAwayDeadline,
            Incomplete,
            report(false, true, true, true),
        ),
    ] {
        let aborted = drained(&[Event::PlannedRequested, cut]);
        assert_eq!(aborted.report(), DrainReport::default());
        assert_eq!(
            aborted
                .on_event(Event::TasksJoined(joined))
                .unwrap()
                .report(),
            expected,
            "{cut:?} then {joined:?}"
        );
    }
    for (cut, joined, expected) in [
        (Event::H3Failed, Joined, report(true, false, false, false)),
        (Event::Emergency, Joined, report(true, false, false, false)),
        (Event::Emergency, Forced, report(true, true, true, false)),
        (
            Event::Deadline {
                streams_outstanding: false,
            },
            Joined,
            report(true, false, true, false),
        ),
        (
            Event::Deadline {
                streams_outstanding: true,
            },
            Joined,
            report(true, true, true, false),
        ),
    ] {
        let aborted = drained(&[Event::PlannedRequested, Event::GoAwaySent, cut]);
        assert_eq!(aborted.report(), report(true, false, false, false));
        assert_eq!(
            aborted
                .on_event(Event::TasksJoined(joined))
                .unwrap()
                .report(),
            expected,
            "{cut:?} then {joined:?}"
        );
    }
    for cut in [
        Event::Emergency,
        Event::Deadline {
            streams_outstanding: false,
        },
    ] {
        let aborted = drained(&[
            Event::PlannedRequested,
            Event::GoAwaySent,
            Event::H3Complete,
            cut,
            Event::TasksJoined(Joined),
        ]);
        assert_eq!(aborted.report(), report(true, true, true, false), "{cut:?}");
    }

    // The emergency ordering reports its cleanup only when the listener
    // had begun a planned drain.
    for (published, joined, abandoned, expected) in [
        (false, Incomplete, true, DrainReport::default()),
        (true, Joined, false, DrainReport::default()),
        (true, Forced, false, report(false, true, true, false)),
        (true, Incomplete, false, report(false, true, true, true)),
        (true, Joined, true, report(false, false, false, true)),
    ] {
        let mut state = drained(&[
            Event::EmergencyRequested {
                planned_deadline_published: published,
            },
            Event::TasksJoined(joined),
        ]);
        if abandoned {
            state = state.on_event(Event::PinWatcherAbandoned).unwrap();
        }
        assert_eq!(
            state.report(),
            expected,
            "{published} {joined:?} {abandoned}"
        );
    }
}

#[test]
fn peer_connection_drain_refuses_out_of_order_events() {
    use DrainEvent as Event;
    use DrainOutcome::Joined;
    let serving = PeerConnectionDrain::Serving;
    let requested = drained(&[Event::PlannedRequested]);
    let goaway_sent = drained(&[Event::PlannedRequested, Event::GoAwaySent]);
    let h3_complete = drained(&[
        Event::PlannedRequested,
        Event::GoAwaySent,
        Event::H3Complete,
    ]);
    let emergency = drained(&[Event::EmergencyRequested {
        planned_deadline_published: true,
    }]);
    let finished = drained(&[
        Event::EmergencyRequested {
            planned_deadline_published: true,
        },
        Event::TasksJoined(Joined),
    ]);
    for (state, event) in [
        // Nothing drains before serving ends, and serving ends once.
        (serving, Event::GoAwaySent),
        (serving, Event::TasksJoined(Joined)),
        (requested, Event::PlannedRequested),
        // GOAWAY comes before the HTTP/3 boundary, which comes before
        // the streams are joined.
        (requested, Event::H3Complete),
        (requested, Event::StreamsReturned),
        (requested, Event::TasksJoined(Joined)),
        (goaway_sent, Event::GoAwaySent),
        (goaway_sent, Event::StreamsReturned),
        (goaway_sent, Event::TasksJoined(Joined)),
        (h3_complete, Event::H3Complete),
        (h3_complete, Event::H3Failed),
        (h3_complete, Event::TasksJoined(Joined)),
        // The emergency ordering has no planned steps.
        (emergency, Event::GoAwaySent),
        (emergency, Event::PlannedRequested),
        (emergency, Event::PinWatcherAbandoned),
        // A finished connection only records an abandoned pin watcher,
        // and only once.
        (finished, Event::TasksJoined(Joined)),
        (finished, Event::Emergency),
        (
            finished.on_event(Event::PinWatcherAbandoned).unwrap(),
            Event::PinWatcherAbandoned,
        ),
    ] {
        assert_eq!(
            state.on_event(event),
            Err(IllegalDrainEvent),
            "{state:?} + {event:?}"
        );
    }
    assert!(!DrainOutcome::Joined.forced() && !DrainOutcome::Joined.incomplete());
    assert!(DrainOutcome::Forced.forced() && !DrainOutcome::Forced.incomplete());
    assert!(DrainOutcome::Incomplete.forced() && DrainOutcome::Incomplete.incomplete());
}
