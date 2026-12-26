//! Several links to one peer (M7-C223): what is full, and what all of them
//! may hold together.

use super::{
    absence_tests::{binding, destination_binding, open_owner_token},
    *,
};
use std::sync::OnceLock;
use tokio::sync::{mpsc, watch};
use tunnel_catalog::OwnerClaim;
use tunnel_cluster::{
    envelope::{Destination, InternalRequest, OperationStatusRequest},
    peer_frame::{MAX_CONCURRENT_STREAMS, ResourceError, ResourceLimit},
};
use uuid::Uuid;

use crate::routing::OwnerRoute;

const LINKS: usize = 16;
const SECOND: Duration = Duration::from_secs(1);
const CHUNK: usize = 60_000;
/// Room for three chunks and for the envelopes, not for four chunks.
const CAP: usize = 3 * CHUNK + CHUNK / 2;

async fn fixture(streams: usize, handler: Option<Arc<dyn PeerRequestHandler>>) -> H3Fixture {
    tolerating(0, streams, handler).await
}

async fn tolerating(
    tolerates: usize,
    streams: usize,
    handler: Option<Arc<dyn PeerRequestHandler>>,
) -> H3Fixture {
    let asking = Asking {
        links: Some(LINKS),
        tolerates,
        ..Asking::for_streams(streams)
    };
    let mode = ProbeMode::Runtime;
    let fixture =
        H3Fixture::new_with_optional_handler(mode, streams, SECOND, 20 * SECOND, handler, asking)
            .await;
    fixture
        .client_readiness
        .record_probe(&fixture.target, PeerProbeState::Reachable)
        .await
        .expect("probe");
    let client = &fixture.client_runtime.client;
    client.peer_takes(fixture.destination(), LINKS).await;
    fixture
}

async fn open(
    runtime: &PeerRuntime,
    target: &PeerRouteTarget,
) -> Result<PeerExchange, PeerRuntimeError> {
    let route = OwnerRoute::Remote {
        owner: OwnerClaim {
            token: open_owner_token(),
            lease_expires_at: Utc::now() + chrono::Duration::seconds(60),
        },
        peer: Some(destination_binding(target)),
    };
    let envelope = RequestEnvelope::new(
        // A call, which has none of the places that the relays keep.
        InternalRoute::OperationStatus,
        "links",
        PeerIdentity::new(SOURCE_NODE, SOURCE_BOOT),
        Destination::new(open_owner_token(), Uuid::from_u128(3)),
        2_000,
        Some(2_000),
        InternalRequest::OperationStatus(OperationStatusRequest {
            operation_id: "links".to_owned(),
        }),
    );
    runtime.open(&route, envelope).await
}

/// This relay has no stream left on any link.  That says nothing of the peer,
/// also where no unreachable peer is tolerated.
#[tokio::test]
async fn a_request_that_finds_every_link_full_leaves_the_route_reachable() {
    let fixture = fixture(4, None).await;
    let runtime = &fixture.client_runtime;
    let mut held = Vec::new();
    let full = loop {
        let connection = runtime.client.connect(fixture.destination());
        match connection.await {
            Ok(connection) => {
                let stream = connection.open(H3Fixture::customer_request()).await;
                held.push(stream.expect("a stream of a link with room"));
            }
            Err(error) => break error,
        }
    };
    assert!(matches!(full, PeerTransportError::Capacity), "{full:?}");
    // One stream of the first is kept for the relays themselves.
    assert_eq!(held.len(), 4 * LINKS - 1);

    let refused = open(runtime, &fixture.target).await.map(drop);
    assert!(
        matches!(
            refused,
            Err(PeerRuntimeError::Transport(PeerTransportError::Capacity))
        ),
        "{refused:?}"
    );
    let route = fixture.client_readiness.route_readiness(DESTINATION_NODE);
    assert_eq!(route.expect("route").state, PeerProbeState::Reachable);
    assert!(fixture.client_readiness.is_ready());

    drop(held);
    fixture.shutdown().await;
}

/// Where unreachable peers are tolerated, a full first link refuses nothing
/// while another has room, and trouble on another link says nothing of the
/// peer while the first one answers.
#[tokio::test]
async fn one_link_does_not_speak_for_the_others() {
    let fixture = tolerating(1, 4, None).await;
    let destination = binding(DESTINATION_NODE, DESTINATION_BOOT, &fixture.target);
    let bindings = Arc::new(move |_: &str, _: &str, _: DateTime<Utc>| {
        std::future::ready(Ok(destination.clone()))
    });
    let total = TotalBytes::new(100 * CAP);
    let runtime = &within(&fixture.client_runtime, bindings, &total);
    let readiness = &fixture.client_readiness;
    // The relays' own requests go over the first connection.
    let first = || {
        let client = &runtime.client;
        client.connect_for(fixture.destination(), PeerUse::Own)
    };
    let mut held = Vec::new();
    for _ in 0..3 {
        let first = first().await.expect("link");
        let stream = first.open(H3Fixture::customer_request());
        held.push(stream.await.expect("a stream of the first link"));
    }
    let full = PeerProbeState::CapacityExhausted;
    readiness
        .record_probe(&fixture.target, full)
        .await
        .expect("probe");
    let second = open(runtime, &fixture.target).await;
    let second = second.expect("the second link has room");

    let state = || {
        readiness
            .route_readiness(DESTINATION_NODE)
            .expect("route")
            .state
    };
    let silent = PeerRuntimeError::Transport(PeerTransportError::Silent);
    let reachable = PeerProbeState::Reachable;
    readiness
        .record_probe(&fixture.target, reachable)
        .await
        .expect("probe");
    let hook = second.route_hook.clone().expect("a hook");
    hook.observe(&silent).await;
    assert_eq!(state(), PeerProbeState::Reachable);
    let first = first().await;
    first.expect("link").shutdown().await.expect("closed");
    hook.observe(&silent).await;
    assert_eq!(state(), PeerProbeState::Unreachable);
    drop((held, second));
    fixture.shutdown().await;
}

/// Without room for its envelope nothing of a request is sent, and its caller
/// may try again.
#[tokio::test]
async fn a_request_without_room_for_its_envelope_was_not_sent() {
    let fixture = fixture(2, None).await;
    let bound = binding(DESTINATION_NODE, DESTINATION_BOOT, &fixture.target);
    let destination =
        Arc::new(move |_: &str, _: &str, _: DateTime<Utc>| std::future::ready(Ok(bound.clone())));
    let runtime = within(&fixture.client_runtime, destination, &TotalBytes::new(16));
    let refused = open(&runtime, &fixture.target).await.map(drop);
    assert!(
        matches!(
            refused,
            Err(PeerRuntimeError::Transport(PeerTransportError::Capacity))
        ),
        "{refused:?}"
    );
    drop(runtime);
    fixture.shutdown().await;
}

/// A link that drains keeps its streams, and its successor starts with none.
#[tokio::test]
async fn the_successor_of_a_draining_link_has_a_record_budget_of_its_own() {
    let total = TotalBytes::new(CAP);
    let budgets = DestinationBudgets::new(2, Some(total.clone()));
    let link = async |it| budgets.checkout(BudgetOf::Link(it)).await.expect("budget");
    let kind = PeerRecordKind::ConsumerChunk;
    let draining: Vec<_> = {
        let budget = link(1).await;
        let streams = (0..MAX_CONCURRENT_STREAMS).map(|_| budget.open_stream().expect("stream"));
        streams.collect()
    };
    assert!(link(1).await.open_stream().is_err());
    let successor: Vec<_> = {
        let budget = link(2).await;
        let streams = (0..MAX_CONCURRENT_STREAMS).map(|_| budget.open_stream().expect("stream"));
        streams.collect()
    };
    // Both hold their records within the one bound.
    let held = [
        draining[0].reserve(kind, CHUNK).expect("room"),
        draining[1].reserve(kind, CHUNK).expect("room"),
        successor[0].reserve(kind, CHUNK).expect("room"),
    ];
    assert!(matches!(
        successor[1].reserve(kind, CHUNK),
        Err(ResourceError::Exhausted {
            limit: ResourceLimit::TotalBytes,
            ..
        })
    ));
    drop((held, draining));
    // A link that ended makes room in the table, and one in use does not.
    let _third = link(3).await;
    assert_eq!(link(2).await.active_streams(), MAX_CONCURRENT_STREAMS);
    assert_eq!(total.held(), 0);
}

/// A table of two never gives a link that is in use a second budget, also when
/// only a record is left of it, and refuses more than twice its size.
#[tokio::test]
async fn a_link_in_use_never_gets_a_second_record_budget() {
    let total = TotalBytes::new(CAP);
    let budgets = DestinationBudgets::new(2, Some(total.clone()));
    let link = async |it| budgets.checkout(BudgetOf::Link(it)).await;
    let mut kept = Vec::new();
    for it in 1..=4 {
        let stream = link(it).await.expect("budget").open_stream();
        let record = stream
            .expect("stream")
            .reserve(PeerRecordKind::ConsumerChunk, 100);
        kept.push(record.expect("room"));
    }
    for it in 1..=4 {
        let budget = link(it).await.expect("budget");
        assert!(budget.reserved_bytes() >= 100, "link {it}");
    }
    let refused = link(5).await.map(drop);
    assert!(matches!(
        refused,
        Err(PeerRuntimeError::Transport(PeerTransportError::Capacity))
    ));
    kept.pop();
    assert_eq!(link(5).await.expect("budget").reserved_bytes(), 0);
    assert!(link(1).await.expect("budget").reserved_bytes() >= 100);
}

/// What a side that holds on to its records got: how many, and what ended it.
type Held = (usize, Option<PeerRuntimeError>);

/// Read until the end or an error, and keep every record until `release`.
macro_rules! hold {
    ($recv:expr, $results:expr, $release:expr) => {{
        let mut records = Vec::new();
        let ended = loop {
            match $recv.recv_message().await {
                Ok(Some(record)) => records.push(record),
                Ok(None) => break None,
                Err(error) => break Some(error),
            }
        };
        let _ = $results.send((records.len(), ended)).await;
        let _ = $release.wait_for(|it| *it).await;
    }};
}

/// An owner that reads and keeps all that is sent, or sends two chunks.
struct Owner {
    runtime: Arc<OnceLock<PeerRuntime>>,
    reads: bool,
    results: mpsc::Sender<Held>,
    release: watch::Receiver<bool>,
}

impl PeerRequestHandler for Owner {
    fn handle(
        &self,
        identity: TlsIdentity,
        request: Request<()>,
        stream: PeerServerStream,
    ) -> PeerHandlerFuture {
        let runtime = self.runtime.get().expect("runtime").clone();
        let (reads, results, mut release) =
            (self.reads, self.results.clone(), self.release.clone());
        Box::pin(async move {
            let inbound = runtime.accept_inbound(identity, request, stream).await;
            let (mut send, mut recv) = inbound.expect("inbound").split();
            send.respond(StatusCode::OK).await.expect("head");
            if reads {
                hold!(recv, results, release);
            } else {
                for _ in 0..2 {
                    let sent = send.send_message(PeerRecordKind::ConsumerChunk, &[7; CHUNK]);
                    sent.await.expect("chunk");
                }
            }
            // The other side may have given up.
            let _ = send.finish().await;
            Ok(())
        })
    }
}

/// `runtime` with `bindings`, and all its records within `total`.
fn within(
    runtime: &PeerRuntime,
    bindings: Arc<dyn PeerBindingProvider>,
    total: &TotalBytes,
) -> PeerRuntime {
    let mut runtime = PeerRuntime::clone(runtime);
    runtime.bindings = bindings;
    runtime.budgets = Arc::new(DestinationBudgets::new(LINKS, Some(total.clone())));
    runtime.records = Some(total.clone());
    runtime
}

/// Two requests on two links, each with two chunks for a side that keeps what
/// it gets.  That side has room for three, and gives all of it back.
#[tokio::test]
async fn the_records_of_every_link_have_one_bound_in_both_directions() {
    for owner_reads in [false, true] {
        let (results, mut held) = mpsc::channel(2);
        let (release, released) = watch::channel(false);
        let owner = Arc::new(OnceLock::new());
        let handler = Owner {
            runtime: owner.clone(),
            reads: owner_reads,
            results: results.clone(),
            release: released.clone(),
        };
        // Two streams a link, of which one is kept free.
        let fixture = fixture(2, Some(Arc::new(handler))).await;
        let (small, ample) = (TotalBytes::new(CAP), TotalBytes::new(100 * CAP));
        let (ours, theirs) = if owner_reads {
            (&ample, &small)
        } else {
            (&small, &ample)
        };
        let provider = |node, boot, target: &PeerRouteTarget| {
            let binding = binding(node, boot, target);
            Arc::new(move |_: &str, _: &str, _: DateTime<Utc>| {
                std::future::ready(Ok(binding.clone()))
            })
        };
        let destination = provider(DESTINATION_NODE, DESTINATION_BOOT, &fixture.target);
        let source = provider(SOURCE_NODE, SOURCE_BOOT, &fixture.server_route);
        let _ = owner.set(within(&fixture.server_runtime, source, theirs));
        let runtime = within(&fixture.client_runtime, destination, ours);

        let mut asking = tokio::task::JoinSet::new();
        for _ in 0..2 {
            let exchange = open(&runtime, &fixture.target).await.expect("exchange");
            let (mut send, mut recv) = exchange.split();
            let (results, mut released) = (results.clone(), released.clone());
            asking.spawn(async move {
                if owner_reads {
                    for _ in 0..2 {
                        let sent = send.send_message(PeerRecordKind::ConsumerChunk, &[7; CHUNK]);
                        // The owner may have given up.
                        let _ = sent.await;
                    }
                    let _ = send.finish().await;
                    while let Ok(Some(_)) = recv.recv_message().await {}
                } else {
                    send.finish().await.expect("finish");
                    hold!(recv, results, released);
                }
            });
        }
        let first = held.recv().await.expect("first");
        let second = held.recv().await.expect("second");
        assert_eq!(first.0 + second.0, 3, "{first:?} {second:?}");
        let ends = [first.1, second.1];
        assert!(ends.iter().any(Option::is_none), "{ends:?}");
        let refused = ends.iter().flatten().next().expect("one was refused");
        assert!(
            matches!(
                refused,
                PeerRuntimeError::Frame(PeerFrameError::Resource(ResourceError::Exhausted {
                    limit: ResourceLimit::TotalBytes,
                    ..
                }))
            ),
            "{refused:?}"
        );
        assert!(small.held() >= 3 * CHUNK && small.held() <= CAP);

        release.send_replace(true);
        while let Some(asked) = asking.join_next().await {
            asked.expect("asking task");
        }
        timeout(5 * SECOND, async {
            while small.held() + ample.held() > 0 {
                tokio::time::sleep(SECOND / 50).await;
            }
        })
        .await
        .expect("every byte is given back");
        drop(runtime);
        fixture.shutdown().await;
    }
}
