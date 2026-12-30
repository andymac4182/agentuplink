//! Application-selected RPC and bulk stream admission on real peer links.

use super::{Leaf, Pki, SERVER_NAME, TestResult, post};
use bytes::Bytes;
use http::{Request, Response};
use mesh_transport::{
    admission::AdmissionLimits,
    isolation::{IsolationLimits, WorkClass},
};
use std::{sync::Arc, time::Duration};
use tokio::{
    net::TcpListener,
    sync::{Notify, watch},
    task::JoinHandle,
    time::{Instant, timeout},
};
use tokio_util::sync::CancellationToken;
use tunnel_transport::{
    ApprovedPeerPins, PeerAdmissionDirectory, PeerCarrier, PeerClient, PeerClientStream,
    PeerDestination, PeerServer, PeerServerStream, PeerTcpListener, PeerTransportError,
    PeerTransportLimits, RotatingPeerIdentity, SharedPeerPins, StagedPeerIdentity, TlsIdentity,
};

const PATIENCE: Duration = Duration::from_secs(5);
const RESPONSE_BODY: &[u8] = b"retained synthetic response";

fn pins(leaves: &[&Leaf]) -> SharedPeerPins {
    SharedPeerPins::new(
        ApprovedPeerPins::new(leaves.iter().map(|leaf| leaf.pin)).expect("approved pins"),
    )
    .expect("shared pins")
}

struct TestServer {
    held: Arc<Notify>,
    dispatches: watch::Receiver<usize>,
    release: watch::Sender<bool>,
    cancel: CancellationToken,
    task: JoinHandle<Result<(), PeerTransportError>>,
}

impl TestServer {
    async fn wait_for_dispatches(&mut self, expected: usize) -> TestResult {
        let count = timeout(
            PATIENCE,
            self.dispatches.wait_for(|count| *count >= expected),
        )
        .await??;
        assert_eq!(*count, expected);
        Ok(())
    }

    async fn stop(self) -> TestResult {
        self.cancel.cancel();
        timeout(PATIENCE, self.task).await???;
        Ok(())
    }
}

async fn setup(
    carrier: PeerCarrier,
) -> TestResult<(
    TestServer,
    PeerClient,
    PeerDestination,
    (Arc<RotatingPeerIdentity>, StagedPeerIdentity),
)> {
    let pki = Pki::new()?;
    let caller = pki.relay("relay-caller")?;
    let successor = pki.relay("relay-caller")?;
    let owner = pki.relay("relay-owner")?;
    let limits = PeerTransportLimits {
        max_streams_per_connection: 2,
        ..PeerTransportLimits::default()
    };
    let owner_identity = pki.identity(&owner)?;
    let caller_identity = pki.identity(&caller)?;

    let mut quic = owner_identity.quinn_server_config(pki.ca.pem().as_bytes())?;
    limits.apply_to_server_config(&mut quic)?;
    let endpoint = quinn::Endpoint::server(quic, "127.0.0.1:0".parse()?)?;
    let udp_address = endpoint.local_addr()?;
    let held = Arc::new(Notify::new());
    let (handler_dispatches, dispatches) = watch::channel(0);
    let (release, released) = watch::channel(false);
    let handler_held = held.clone();
    let handler = move |_identity: TlsIdentity, request: Request<()>, stream: PeerServerStream| {
        let held = handler_held.clone();
        let dispatches = handler_dispatches.clone();
        let mut released = released.clone();
        async move {
            dispatches.send_modify(|count| *count += 1);
            let path = request.uri().path().to_owned();
            let (mut send, mut recv) = stream.split();
            while recv.recv_chunk().await?.is_some() {}
            if path.starts_with("/hold") {
                held.notify_one();
                let _ = released.wait_for(|open| *open).await;
            }
            send.send_response(Response::new(())).await?;
            if path == "/payload" {
                send.send_chunk(Bytes::from_static(RESPONSE_BODY)).await?;
            }
            send.finish().await
        }
    };
    let server = PeerServer::new_with_pin_provider(
        endpoint,
        pins(&[&caller, &successor]),
        limits.clone(),
        |_: &TlsIdentity, _: &Request<()>| true,
        handler,
    )?;
    let (server, address) = if carrier == PeerCarrier::Http2 {
        let tcp = TcpListener::bind("127.0.0.1:0").await?;
        let address = tcp.local_addr()?;
        let listener = PeerTcpListener::new(
            tcp,
            owner_identity.tcp_server_config(pki.ca.pem().as_bytes())?,
            &[PeerCarrier::Http2],
        );
        (server.with_tcp(listener), address)
    } else {
        (server, udp_address)
    };
    let cancel = CancellationToken::new();
    let task = tokio::spawn(server.serve(cancel.clone()));
    let server = TestServer {
        held,
        dispatches,
        release,
        cancel,
        task,
    };

    let mut client_quic = caller_identity.quinn_client_config(pki.ca.pem().as_bytes())?;
    limits.apply_to_client_config(&mut client_quic)?;
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse()?)?;
    endpoint.set_default_client_config(client_quic);
    let client = PeerClient::new_with_pin_provider(endpoint, pins(&[&owner]), limits.clone())?
        .with_local_identity(caller_identity.clone())
        .with_carriers(
            &[carrier],
            caller_identity.tcp_client_config(pki.ca.pem().as_bytes())?,
        )?;
    let destination = PeerDestination::new(address, SERVER_NAME).with_peer_id("relay-owner");
    Ok((
        server,
        client,
        destination,
        (caller_identity, pki.staged(&successor)?),
    ))
}

async fn receive_empty(stream: &mut PeerClientStream) -> TestResult {
    stream.recv_response().await?;
    assert!(stream.recv_chunk().await?.is_none());
    Ok(())
}

async fn wait_for_bulk_queue(connection: &tunnel_transport::PeerConnectionHandle) -> TestResult {
    timeout(PATIENCE, async {
        loop {
            if connection
                .isolation_usage()
                .expect("configured isolation")
                .bulk
                .queued
                == 1
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await?;
    Ok(())
}

async fn exercise_carrier(carrier: PeerCarrier) -> TestResult {
    let (server, client, destination, _) = setup(carrier).await?;
    let connection = client.connect(destination.clone()).await?;
    let incarnation = connection.incarnation();
    assert!(matches!(
        connection
            .open_with_class(post("/unconfigured"), WorkClass::Rpc)
            .await,
        Err(PeerTransportError::InvalidLimits)
    ));
    assert!(matches!(
        connection.configure_isolation(IsolationLimits::new(2, 1)),
        Err(PeerTransportError::InvalidLimits)
    ));
    let limits = IsolationLimits::new(1, 1);
    connection.configure_isolation(limits)?;
    let clone = connection.clone();
    clone.configure_isolation(limits)?;
    assert!(matches!(
        clone.configure_isolation(IsolationLimits::new(2, 1)),
        Err(PeerTransportError::InvalidLimits)
    ));
    assert_eq!(connection.incarnation(), incarnation);
    assert!(connection.isolation_usage().is_some());

    let admission = client
        .admission_directory()
        .budget_for("relay-owner".to_owned())?;
    let mut first_bulk = connection
        .open_with_class(post("/hold-first"), WorkClass::Bulk)
        .await?;
    first_bulk.finish().await?;
    timeout(PATIENCE, server.held.notified()).await?;
    assert_eq!(
        connection.isolation_usage().expect("isolation").bulk.active,
        1
    );
    assert_eq!(admission.usage().peer.active_streams.used, 1);
    assert_eq!(admission.usage().global.active_streams.used, 1);

    let canceled = {
        let connection = connection.clone();
        tokio::spawn(async move {
            connection
                .open_with_class_until(
                    post("/cancelled-bulk"),
                    WorkClass::Bulk,
                    Instant::now() + PATIENCE,
                )
                .await
        })
    };
    wait_for_bulk_queue(&connection).await?;
    assert_eq!(admission.usage().peer.queued_work.used, 1);
    canceled.abort();
    assert!(matches!(canceled.await, Err(error) if error.is_cancelled()));
    assert_eq!(
        connection.isolation_usage().expect("isolation").bulk.queued,
        0
    );
    assert_eq!(
        connection.isolation_usage().expect("isolation").bulk.active,
        1
    );
    assert_eq!(admission.usage().peer.queued_work.used, 0);

    let waiting_bulk = {
        let connection = connection.clone();
        tokio::spawn(async move {
            let mut stream = connection
                .open_with_class_until(
                    post("/hold-second"),
                    WorkClass::Bulk,
                    Instant::now() + PATIENCE,
                )
                .await?;
            stream.finish().await?;
            Ok::<_, PeerTransportError>(stream)
        })
    };
    wait_for_bulk_queue(&connection).await?;
    assert_eq!(admission.usage().peer.queued_work.used, 1);

    let mut rpc = connection
        .open_with_class(post("/rpc"), WorkClass::Rpc)
        .await?;
    rpc.finish().await?;
    receive_empty(&mut rpc).await?;
    drop(rpc);
    let usage = connection.isolation_usage().expect("isolation");
    assert_eq!(usage.rpc.active, 0);
    assert_eq!(usage.bulk.active, 1);
    assert_eq!(admission.usage().peer.active_streams.used, 1);
    assert_eq!(admission.usage().global.active_streams.used, 1);

    server.release.send_replace(true);
    receive_empty(&mut first_bulk).await?;
    server.release.send_replace(false);
    drop(first_bulk);

    let mut second_bulk = timeout(PATIENCE, waiting_bulk).await???;
    timeout(PATIENCE, server.held.notified()).await?;
    assert_eq!(
        connection.isolation_usage().expect("isolation").bulk.active,
        1
    );
    assert_eq!(
        connection.isolation_usage().expect("isolation").bulk.queued,
        0
    );
    assert_eq!(admission.usage().peer.queued_work.used, 0);
    server.release.send_replace(true);
    receive_empty(&mut second_bulk).await?;
    drop(second_bulk);

    let mut payload = connection
        .open_with_class(post("/payload"), WorkClass::Rpc)
        .await?;
    payload.finish().await?;
    let (send, mut recv) = payload.split();
    recv.recv_response().await?;
    let retained = recv.recv_owned_chunk().await?.expect("response chunk");
    assert_eq!(retained.as_ref(), RESPONSE_BODY);
    assert!(recv.recv_owned_chunk().await?.is_none());
    drop((send, recv));
    assert_eq!(
        connection.isolation_usage().expect("isolation").rpc.active,
        0
    );
    assert_eq!(admission.usage().peer.active_streams.used, 0);
    assert_eq!(admission.usage().global.active_streams.used, 0);
    assert_eq!(connection.body_bytes_charged(), RESPONSE_BODY.len());
    drop(retained);
    assert_eq!(connection.body_bytes_charged(), 0);

    client.shutdown().await?;
    server.stop().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn classified_h2_and_h3_streams_preserve_progress_and_release_charges() -> TestResult {
    for carrier in [PeerCarrier::Http2, PeerCarrier::Http3] {
        exercise_carrier(carrier).await?;
    }
    Ok(())
}

async fn check_class_deadlines(carrier: PeerCarrier) -> TestResult {
    let (server, client, destination, _) = setup(carrier).await?;
    let connection = client.connect(destination).await?;
    assert_eq!(connection.peer_identity().role_id(), "relay-owner");
    let incarnation = connection.incarnation();
    connection.configure_isolation(IsolationLimits::new(1, 1))?;
    assert_eq!(connection.incarnation(), incarnation);
    let admission = client
        .admission_directory()
        .budget_for("relay-owner".to_owned())?;

    assert!(matches!(
        connection
            .open_with_class_until(post("/expired-class"), WorkClass::Rpc, Instant::now())
            .await,
        Err(PeerTransportError::Capacity)
    ));
    let isolation = connection.isolation_usage().expect("configured isolation");
    assert_eq!(isolation.rpc.queued, 0);
    assert_eq!(isolation.rpc.active, 0);
    assert_eq!(isolation.bulk.queued, 0);
    assert_eq!(isolation.bulk.active, 0);
    assert_eq!(admission.usage().peer.queued_work.used, 0);
    assert_eq!(admission.usage().global.queued_work.used, 0);
    assert_eq!(admission.usage().peer.active_streams.used, 0);
    assert_eq!(admission.usage().global.active_streams.used, 0);
    assert_eq!(*server.dispatches.borrow(), 0);

    let mut held = connection
        .open_with_class(post("/hold-deadline"), WorkClass::Bulk)
        .await?;
    held.finish().await?;
    timeout(PATIENCE, server.held.notified()).await?;
    assert_eq!(
        connection.isolation_usage().expect("isolation").bulk.active,
        1
    );
    assert_eq!(admission.usage().peer.active_streams.used, 1);
    assert_eq!(admission.usage().global.active_streams.used, 1);
    assert_eq!(*server.dispatches.borrow(), 1);

    let queued = {
        let connection = connection.clone();
        tokio::spawn(async move {
            connection
                .open_with_class_until(
                    post("/queued-deadline"),
                    WorkClass::Bulk,
                    Instant::now() + Duration::from_secs(2),
                )
                .await
        })
    };
    wait_for_bulk_queue(&connection).await?;
    let isolation = connection.isolation_usage().expect("isolation");
    assert_eq!(isolation.bulk.queued, 1);
    assert_eq!(isolation.bulk.active, 1);
    assert_eq!(admission.usage().peer.queued_work.used, 1);
    assert_eq!(admission.usage().global.queued_work.used, 1);
    assert_eq!(admission.usage().peer.active_streams.used, 1);
    assert_eq!(admission.usage().global.active_streams.used, 1);
    assert_eq!(*server.dispatches.borrow(), 1);

    assert!(matches!(
        timeout(PATIENCE, queued).await??,
        Err(PeerTransportError::Capacity)
    ));
    let isolation = connection.isolation_usage().expect("isolation");
    assert_eq!(isolation.bulk.queued, 0);
    assert_eq!(isolation.bulk.active, 1);
    assert_eq!(admission.usage().peer.queued_work.used, 0);
    assert_eq!(admission.usage().global.queued_work.used, 0);
    assert_eq!(admission.usage().peer.active_streams.used, 1);
    assert_eq!(admission.usage().global.active_streams.used, 1);
    assert_eq!(*server.dispatches.borrow(), 1);

    server.release.send_replace(true);
    receive_empty(&mut held).await?;
    drop(held);
    assert_eq!(
        connection.isolation_usage().expect("isolation").bulk.active,
        0
    );
    assert_eq!(admission.usage().peer.active_streams.used, 0);
    assert_eq!(admission.usage().global.active_streams.used, 0);
    client.shutdown().await?;
    server.stop().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn classified_expired_and_queued_deadlines_release_both_admission_scopes() -> TestResult {
    for carrier in [PeerCarrier::Http2, PeerCarrier::Http3] {
        check_class_deadlines(carrier).await?;
    }
    Ok(())
}

async fn check_class_retirement(carrier: PeerCarrier) -> TestResult {
    let (server, client, destination, (caller_identity, successor)) = setup(carrier).await?;
    assert_eq!(caller_identity.generation(), 1);
    let connection = client.connect(destination.clone()).await?;
    assert_eq!(connection.peer_identity().role_id(), "relay-owner");
    connection.configure_isolation(IsolationLimits::new(1, 1))?;
    let admission = client
        .admission_directory()
        .budget_for("relay-owner".to_owned())?;
    let mut held = connection
        .open_with_class(post("/hold-retirement"), WorkClass::Bulk)
        .await?;
    held.finish().await?;
    timeout(PATIENCE, server.held.notified()).await?;

    let queued = {
        let connection = connection.clone();
        tokio::spawn(async move {
            connection
                .open_with_class_if_current(
                    post("/retired-class-turn"),
                    WorkClass::Bulk,
                    Instant::now() + PATIENCE,
                    None,
                )
                .await
        })
    };
    wait_for_bulk_queue(&connection).await?;
    assert_eq!(
        connection.isolation_usage().expect("isolation").bulk.queued,
        1
    );
    assert_eq!(
        connection.isolation_usage().expect("isolation").bulk.active,
        1
    );
    assert_eq!(admission.usage().peer.queued_work.used, 1);
    assert_eq!(admission.usage().global.queued_work.used, 1);
    assert_eq!(admission.usage().peer.active_streams.used, 1);
    assert_eq!(admission.usage().global.active_streams.used, 1);
    assert_eq!(*server.dispatches.borrow(), 1);

    // A newer identity causes a pool drain. Forced retirement would
    // cancel the admitted request as well as the queued one.
    assert_eq!(caller_identity.install(successor)?, 2);
    let replacement = client.connect(destination).await?;
    assert_ne!(connection.incarnation(), replacement.incarnation());
    assert_eq!(client.draining_connection_count(), 1);
    assert!(matches!(timeout(PATIENCE, queued).await??, Ok(None)));
    assert_eq!(*server.dispatches.borrow(), 1);
    assert_eq!(
        connection.isolation_usage().expect("isolation").bulk.queued,
        0
    );
    assert_eq!(
        connection.isolation_usage().expect("isolation").bulk.active,
        1
    );
    assert_eq!(admission.usage().peer.queued_work.used, 0);
    assert_eq!(admission.usage().global.queued_work.used, 0);
    assert_eq!(admission.usage().peer.active_streams.used, 1);
    assert_eq!(admission.usage().global.active_streams.used, 1);

    server.release.send_replace(true);
    receive_empty(&mut held).await?;
    drop(held);
    assert_eq!(
        connection.isolation_usage().expect("isolation").bulk.active,
        0
    );
    assert_eq!(admission.usage().peer.active_streams.used, 0);
    assert_eq!(admission.usage().global.active_streams.used, 0);
    client.shutdown().await?;
    server.stop().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn queued_class_turn_returns_stale_on_pool_retirement_without_dispatch() -> TestResult {
    for carrier in [PeerCarrier::Http2, PeerCarrier::Http3] {
        check_class_retirement(carrier).await?;
    }
    Ok(())
}

async fn check_ordinary_and_class_share_admission(carrier: PeerCarrier) -> TestResult {
    let (mut server, default_client, destination, (caller_identity, _)) = setup(carrier).await?;
    let limits = AdmissionLimits::new(2, 2, 4, 4096);
    let directory = Arc::new(PeerAdmissionDirectory::new(limits, limits, 1)?);
    let client = default_client.with_admission_directory(directory);
    let connection = client.connect(destination.clone()).await?;
    let ordinary_client = client
        .clone()
        .with_local_identity(Arc::clone(&caller_identity));
    let ordinary_connection = ordinary_client.connect(destination).await?;
    assert_eq!(connection.peer_identity().role_id(), "relay-owner");
    assert_eq!(ordinary_connection.peer_identity().role_id(), "relay-owner");
    assert_ne!(connection.incarnation(), ordinary_connection.incarnation());
    assert!(connection.isolation_usage().is_none());
    connection.configure_isolation(IsolationLimits::new(1, 1))?;
    assert!(connection.isolation_usage().is_some());
    assert!(ordinary_connection.isolation_usage().is_none());
    let admission = client
        .admission_directory()
        .budget_for("relay-owner".to_owned())?;

    let mut classified = connection
        .open_with_class(post("/hold-configured"), WorkClass::Bulk)
        .await?;
    classified.finish().await?;
    timeout(PATIENCE, server.held.notified()).await?;
    assert_eq!(
        connection.isolation_usage().expect("isolation").bulk.active,
        1
    );
    assert_eq!(
        connection.isolation_usage().expect("isolation").rpc.active,
        0
    );
    assert_eq!(
        connection.isolation_usage().expect("isolation").bulk.queued,
        0
    );
    assert_eq!(
        connection.isolation_usage().expect("isolation").rpc.queued,
        0
    );
    assert_eq!(admission.usage().peer.active_streams.used, 1);
    assert_eq!(admission.usage().global.active_streams.used, 1);
    assert_eq!(admission.usage().peer.queued_work.used, 0);
    assert_eq!(admission.usage().global.queued_work.used, 0);

    let mut ordinary = ordinary_connection.open(post("/ordinary-open")).await?;
    server.wait_for_dispatches(2).await?;
    assert_eq!(
        connection.isolation_usage().expect("isolation").bulk.active,
        1
    );
    assert_eq!(
        connection.isolation_usage().expect("isolation").rpc.active,
        0
    );
    assert_eq!(
        connection.isolation_usage().expect("isolation").bulk.queued,
        0
    );
    assert_eq!(
        connection.isolation_usage().expect("isolation").rpc.queued,
        0
    );
    assert_eq!(admission.usage().peer.active_streams.used, 2);
    assert_eq!(admission.usage().global.active_streams.used, 2);
    assert_eq!(admission.usage().peer.queued_work.used, 0);
    assert_eq!(admission.usage().global.queued_work.used, 0);

    let queued_ordinary = {
        let ordinary_connection = ordinary_connection.clone();
        tokio::spawn(async move { ordinary_connection.open(post("/queued-ordinary")).await })
    };
    timeout(PATIENCE, async {
        loop {
            let usage = admission.usage();
            if usage.peer.queued_work.used == 1 && usage.global.queued_work.used == 1 {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await?;
    assert_eq!(admission.usage().peer.active_streams.used, 2);
    assert_eq!(admission.usage().global.active_streams.used, 2);
    assert_eq!(
        connection.isolation_usage().expect("isolation").bulk.active,
        1
    );
    assert_eq!(
        connection.isolation_usage().expect("isolation").bulk.queued,
        0
    );
    assert_eq!(*server.dispatches.borrow(), 2);

    ordinary.finish().await?;
    receive_empty(&mut ordinary).await?;
    drop(ordinary);
    let mut queued_ordinary = timeout(PATIENCE, queued_ordinary).await???;
    server.wait_for_dispatches(3).await?;
    assert_eq!(admission.usage().peer.queued_work.used, 0);
    assert_eq!(admission.usage().global.queued_work.used, 0);
    assert_eq!(admission.usage().peer.active_streams.used, 2);
    assert_eq!(admission.usage().global.active_streams.used, 2);

    server.release.send_replace(true);
    receive_empty(&mut classified).await?;
    drop(classified);
    assert_eq!(admission.usage().peer.active_streams.used, 1);
    assert_eq!(admission.usage().global.active_streams.used, 1);
    queued_ordinary.finish().await?;
    receive_empty(&mut queued_ordinary).await?;
    drop(queued_ordinary);
    assert_eq!(admission.usage().peer.active_streams.used, 0);
    assert_eq!(admission.usage().global.active_streams.used, 0);
    assert_eq!(
        connection.isolation_usage().expect("isolation").bulk.active,
        0
    );
    client.shutdown().await?;
    server.stop().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn configured_and_ordinary_connections_share_peer_and_global_admission() -> TestResult {
    for carrier in [PeerCarrier::Http2, PeerCarrier::Http3] {
        check_ordinary_and_class_share_admission(carrier).await?;
    }
    Ok(())
}
