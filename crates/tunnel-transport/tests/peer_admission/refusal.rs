//! Verify typed pre-dispatch refusals and subsequent writes on real peer streams.

use std::{net::SocketAddr, sync::Arc, time::Duration};

use super::{Leaf, Pki, SERVER_NAME, TestResult, post};
use bytes::Bytes;
use http::{Request, Response, StatusCode};
use mesh_transport::admission::{AdmissionBudgetDirectory, AdmissionLimits};
use tokio::{
    net::TcpListener,
    sync::{mpsc, oneshot},
    task::JoinHandle,
    time::timeout,
};
use tokio_util::sync::CancellationToken;
use tunnel_transport::{
    ApprovedPeerPins, PeerAdmissionDirectory, PeerCarrier, PeerClient, PeerClientSend,
    PeerConnectionHandle, PeerDestination, PeerServer, PeerServerStream, PeerTcpListener,
    PeerTransportError, PeerTransportLimits, SharedPeerPins, TlsIdentity,
};

const BOUND: Duration = Duration::from_secs(10);

struct Started {
    path: &'static str,
    release: oneshot::Sender<()>,
}

async fn wait_at_gate(
    started: &mpsc::Sender<Started>,
    path: &'static str,
) -> Result<(), PeerTransportError> {
    let (release, wait) = oneshot::channel();
    started
        .send(Started { path, release })
        .await
        .map_err(|_| PeerTransportError::Cancelled)?;
    wait.await.map_err(|_| PeerTransportError::Cancelled)
}

async fn next_gate(
    started: &mut mpsc::Receiver<Started>,
    expected: &'static str,
) -> TestResult<oneshot::Sender<()>> {
    let event = timeout(BOUND, started.recv())
        .await?
        .ok_or("peer handler stopped before publishing its gate")?;
    assert_eq!(event.path, expected);
    Ok(event.release)
}

struct Fixture {
    client: PeerClient,
    handle: PeerConnectionHandle,
    started: mpsc::Receiver<Started>,
    stop_server: CancellationToken,
    server_task: JoinHandle<Result<(), PeerTransportError>>,
}

impl Fixture {
    async fn start(
        pki: &Pki,
        server_leaf: &Leaf,
        client_leaf: &Leaf,
        carrier: PeerCarrier,
    ) -> TestResult<Self> {
        let server_identity = pki.identity(server_leaf)?;
        let mut server_quic = server_identity.quinn_server_config(pki.ca.pem().as_bytes())?;
        let limits = PeerTransportLimits {
            max_streams_per_connection: 8,
            handshake_timeout: BOUND,
            idle_timeout: BOUND,
            ..PeerTransportLimits::default()
        };
        limits.apply_to_server_config(&mut server_quic)?;
        let endpoint = quinn::Endpoint::server(server_quic, "127.0.0.1:0".parse::<SocketAddr>()?)?;
        let udp = endpoint.local_addr()?;
        let tcp = TcpListener::bind("127.0.0.1:0").await?;
        let tcp_addr = tcp.local_addr()?;

        let (started_tx, started) = mpsc::channel(8);
        let handler = move |_: TlsIdentity, request: Request<()>, mut stream: PeerServerStream| {
            let started = started_tx.clone();
            async move {
                match request.uri().path() {
                    "/occupy" => {
                        wait_at_gate(&started, "/occupy").await?;
                        stream.send_response(Response::new(())).await?;
                        stream.finish().await
                    }
                    "/sibling-reset" => {
                        stream.send_response(Response::new(())).await?;
                        wait_at_gate(&started, "/sibling-reset").await?;
                        Err(PeerTransportError::H3(
                            "synthetic reset after an accepted response head".to_owned(),
                        ))
                    }
                    "/local-cancel" => {
                        wait_at_gate(&started, "/local-cancel").await?;
                        Ok(())
                    }
                    _ => Err(PeerTransportError::PolicyRejected),
                }
            }
        };
        let server_pins = SharedPeerPins::new(ApprovedPeerPins::new([client_leaf.pin])?)?;
        let custom_caps = AdmissionLimits::new(4, 3, 8, 64 * 1024 * 1024);
        let admission: Arc<PeerAdmissionDirectory> =
            Arc::new(AdmissionBudgetDirectory::new(custom_caps, custom_caps, 4)?);
        let server = PeerServer::new_with_pin_provider(
            endpoint,
            server_pins,
            limits.clone(),
            |_: &TlsIdentity, _: &Request<()>| true,
            handler,
        )?
        .with_admission_directory(admission)
        .with_tcp(PeerTcpListener::new(
            tcp,
            server_identity.tcp_server_config(pki.ca.pem().as_bytes())?,
            &[carrier],
        ));
        let stop_server = CancellationToken::new();
        let server_task = tokio::spawn(server.serve(stop_server.clone()));

        let client_identity = pki.identity(client_leaf)?;
        let mut client_quic = client_identity.quinn_client_config(pki.ca.pem().as_bytes())?;
        limits.apply_to_client_config(&mut client_quic)?;
        let mut client_endpoint = quinn::Endpoint::client("127.0.0.1:0".parse()?)?;
        client_endpoint.set_default_client_config(client_quic);
        let client_pins = SharedPeerPins::new(ApprovedPeerPins::new([server_leaf.pin])?)?;
        let client = PeerClient::new_with_pin_provider(client_endpoint, client_pins, limits)?
            .with_local_identity(client_identity.clone())
            .with_carriers(
                &[carrier],
                client_identity.tcp_client_config(pki.ca.pem().as_bytes())?,
            )?;
        let address = if carrier == PeerCarrier::Http3 {
            udp
        } else {
            tcp_addr
        };
        let destination = PeerDestination::new(address, SERVER_NAME).with_peer_id("relay-b");
        let handle = timeout(BOUND, client.connect(destination.clone())).await??;
        Ok(Self {
            client,
            handle,
            started,
            stop_server,
            server_task,
        })
    }

    async fn stop(self) -> TestResult {
        drop(self.handle);
        self.client.shutdown().await?;
        self.stop_server.cancel();
        timeout(BOUND, self.server_task).await???;
        Ok(())
    }
}

// HTTP/2 reports the reset on finish. Quinn explicitly treats a stopped
// send half as a successful finish, so exercise a DATA write there. Bound
// both the amount of data and the wait for the peer's STOP_SENDING.
async fn write_after_reset(
    carrier: PeerCarrier,
    send: &mut PeerClientSend,
) -> Result<(), PeerTransportError> {
    if carrier == PeerCarrier::Http2 {
        return send.finish().await;
    }
    write_until_reset(send).await
}

async fn write_until_reset(send: &mut PeerClientSend) -> Result<(), PeerTransportError> {
    let data = Bytes::from_static(&[0; 4096]);
    for _ in 0..256 {
        send.send_chunk(data.clone()).await?;
        tokio::task::yield_now().await;
    }
    panic!("the peer accepted a full MiB on a refused or reset stream");
}

async fn run_carrier(
    pki: &Pki,
    server_leaf: &Leaf,
    client_leaf: &Leaf,
    carrier: PeerCarrier,
) -> TestResult {
    let mut fixture = Fixture::start(pki, server_leaf, client_leaf, carrier).await?;

    // Three accepted handlers remain parked, while the transport permits
    // eight concurrent streams. The shared admission cap therefore refuses
    // the two additional requests before their handlers see them.
    let occupant = timeout(BOUND, fixture.handle.open(post("/occupy"))).await??;
    let (mut occupant_send, mut occupant_recv) = occupant.split();
    timeout(BOUND, occupant_send.finish()).await??;
    let occupant_release = next_gate(&mut fixture.started, "/occupy").await?;

    let sibling = timeout(BOUND, fixture.handle.open(post("/sibling-reset"))).await??;
    let (mut sibling_send, mut sibling_recv) = sibling.split();
    let sibling_head = timeout(BOUND, sibling_recv.recv_response()).await??;
    assert_eq!(sibling_head.status(), StatusCode::OK);
    let sibling_release = next_gate(&mut fixture.started, "/sibling-reset").await?;

    let locally_cancelled = timeout(BOUND, fixture.handle.open(post("/local-cancel"))).await??;
    let (mut cancel_send, _cancel_recv) = locally_cancelled.split();
    let cancel_release = next_gate(&mut fixture.started, "/local-cancel").await?;

    // Write first on a fresh stream, without polling its response. A native
    // rejection may identify capacity directly. A generic transport error
    // alone cannot show that the peer was stopping or that retry is safe.
    let early = timeout(BOUND, fixture.handle.open(post("/write-first"))).await??;
    let (mut early_send, mut early_recv) = early.split();
    let early_write = timeout(BOUND, write_until_reset(&mut early_send)).await?;
    assert!(
        matches!(
            early_write,
            Err(PeerTransportError::H3(_) | PeerTransportError::Capacity)
        ),
        "{carrier}: unexpected write before reading the refusal: {early_write:?}"
    );
    let head = timeout(BOUND, early_recv.recv_response()).await?;
    assert!(
        matches!(head, Err(PeerTransportError::Capacity)),
        "{carrier}: the response must still identify the refusal: {head:?}"
    );
    drop((early_send, early_recv));

    // Reverse the order on a second stream. This time the writer must see
    // the capacity refusal even if the carrier has discarded its details.
    let refused = timeout(BOUND, fixture.handle.open(post("/refused"))).await??;
    let (mut refused_send, mut refused_recv) = refused.split();
    let refused_head = timeout(BOUND, refused_recv.recv_response()).await?;
    let refusal = refused_head.expect_err("the busy peer must refuse before dispatch");
    assert!(
        matches!(refusal, PeerTransportError::Capacity),
        "{carrier}: expected typed peer capacity refusal, got {refusal:?}"
    );
    let after_refusal = timeout(BOUND, write_after_reset(carrier, &mut refused_send)).await?;
    assert!(
        matches!(after_refusal, Err(PeerTransportError::Capacity)),
        "{carrier}: same-request write lost the typed refusal: {after_refusal:?}"
    );

    // This accepted sibling got a successful response head before the other
    // request was refused. Its later remote reset remains an ambiguous stream
    // error, proving refusal evidence does not cross request boundaries.
    sibling_release
        .send(())
        .map_err(|_| "sibling handler ended before its reset gate")?;
    let sibling_body = timeout(BOUND, sibling_recv.recv_chunk()).await?;
    assert!(
        matches!(sibling_body, Err(PeerTransportError::H3(_))),
        "{carrier}: successful-head sibling was reclassified: {sibling_body:?}"
    );
    let sibling_write = timeout(BOUND, write_after_reset(carrier, &mut sibling_send)).await?;
    assert!(
        matches!(sibling_write, Err(PeerTransportError::H3(_))),
        "{carrier}: sibling's inactive write was not generic: {sibling_write:?}"
    );

    // Local cancellation has its own generic result and must not become a
    // pre-dispatch classification.
    cancel_send.cancel();
    let local_write = timeout(BOUND, write_after_reset(carrier, &mut cancel_send)).await?;
    assert!(
        matches!(local_write, Err(PeerTransportError::H3(_))),
        "{carrier}: explicit local cancellation was reclassified: {local_write:?}"
    );
    cancel_release
        .send(())
        .map_err(|_| "cancel handler ended before its release gate")?;

    // The held, admitted request remains healthy after its sibling refusal.
    occupant_release
        .send(())
        .map_err(|_| "occupant handler ended before its release gate")?;
    let occupant_head = timeout(BOUND, occupant_recv.recv_response()).await??;
    assert_eq!(occupant_head.status(), StatusCode::OK);
    assert!(timeout(BOUND, occupant_recv.recv_chunk()).await??.is_none());

    fixture.stop().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_h2_and_h3_refusals_survive_same_stream_write_errors() -> TestResult {
    let pki = Pki::new()?;
    let server_leaf = pki.relay("relay-b")?;
    let client_leaf = pki.relay("relay-a")?;
    run_carrier(&pki, &server_leaf, &client_leaf, PeerCarrier::Http2).await?;
    run_carrier(&pki, &server_leaf, &client_leaf, PeerCarrier::Http3).await?;
    Ok(())
}
