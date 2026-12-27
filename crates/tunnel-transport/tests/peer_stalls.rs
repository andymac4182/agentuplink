//! Exercise both directions of a real peer H3 connection at the stream limit.

use std::{net::SocketAddr, time::Duration};

use bytes::Bytes;
use futures_util::future::select_all;
use http::{Request, Response, StatusCode};
use mesh_test_support::peer_delay;
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, SanType,
};
use tokio::{
    sync::mpsc,
    time::{Instant, sleep, timeout},
};
use tokio_util::sync::CancellationToken;
use tunnel_transport::{
    ApprovedPeerPins, PeerClient, PeerClientStream, PeerConnectionHandle, PeerDestination,
    PeerServer, PeerServerConnectionStats, PeerServerDiagnostics, PeerServerStream,
    PeerTransportError, PeerTransportLimits, TlsIdentity, load_peer_client_config_from_pem,
    load_peer_server_config_from_pem, spki_sha256_from_der,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

const NAME: &str = "relay.test";
const UNREAD: usize = 127;
const WRITE: &[u8] = &[0x5a; 16 * 1024];

#[derive(Clone, Copy, Debug)]
enum Case {
    Requests(bool),
    Responses(bool),
    Timing(u64),
    PausedBulk,
    DroppedHead,
    Dropped(bool),
    CancelledData(bool),
    OwnedChunks,
    RetainedCharge,
}

fn endpoints(
    limits: &PeerTransportLimits,
    client_limits: &PeerTransportLimits,
) -> TestResult<(PeerClient, SocketAddr, quinn::Endpoint, ApprovedPeerPins)> {
    let (local, owner_pins, server, client_pins) = quic_endpoints(limits, client_limits)?;
    let ingress = local.local_addr()?;
    Ok((
        PeerClient::new(local, owner_pins, client_limits.clone())?,
        ingress,
        server,
        client_pins,
    ))
}

fn quic_endpoints(
    limits: &PeerTransportLimits,
    client_limits: &PeerTransportLimits,
) -> TestResult<(
    quinn::Endpoint,
    ApprovedPeerPins,
    quinn::Endpoint,
    ApprovedPeerPins,
)> {
    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(DnType::CommonName, "stall test CA");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca = CertifiedIssuer::self_signed(params, KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65)?)?;
    let relay = |node: &str| -> TestResult<(String, String, ApprovedPeerPins)> {
        let key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65)?;
        let mut params = CertificateParams::new(vec![NAME.to_owned()])?;
        params.subject_alt_names.push(SanType::URI(
            format!("urn:agent-tunnel:peer:{node}").try_into()?,
        ));
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        let leaf = params.signed_by(&key, &ca)?;
        Ok((
            format!("{}{}", leaf.pem(), ca.pem()),
            key.serialize_pem(),
            ApprovedPeerPins::new([spki_sha256_from_der(leaf.der())?])?,
        ))
    };
    let (chain, key, owner_pins) = relay("relay-b")?;
    let mut config =
        load_peer_server_config_from_pem(chain.as_bytes(), key.as_bytes(), ca.pem().as_bytes())?;
    limits.apply_to_server_config(&mut config)?;
    let server = quinn::Endpoint::server(config, "127.0.0.1:0".parse()?)?;
    let (chain, key, client_pins) = relay("relay-a")?;
    let mut config =
        load_peer_client_config_from_pem(chain.as_bytes(), key.as_bytes(), ca.pem().as_bytes())?;
    client_limits.apply_to_client_config(&mut config)?;
    let mut local = quinn::Endpoint::client("127.0.0.1:0".parse()?)?;
    local.set_default_client_config(config);
    Ok((local, owner_pins, server, client_pins))
}

fn post(path: &str) -> Request<()> {
    Request::post(format!("https://{NAME}/{path}"))
        .header("content-type", "application/octet-stream")
        .header(
            "x-test-route",
            "owner-001/volume-001/session-001/handle-001",
        )
        .body(())
        .unwrap()
}

fn payload(kib: usize) -> Vec<u8> {
    (0..(kib * 1024 / 8) as u64)
        .flat_map(u64::to_le_bytes)
        .collect()
}

async fn exchange(link: &PeerConnectionHandle, body: &[u8]) -> Result<(), PeerTransportError> {
    let (mut tx, mut rx) = link.open(post("echo")).await?.split();
    let upload = async {
        tx.send_chunked(body).await?;
        tx.finish().await
    };
    let download = async {
        assert_eq!(rx.recv_response().await?.status(), StatusCode::OK);
        let mut offset = 0;
        while let Some(chunk) = rx.recv_chunk().await? {
            let end = offset + chunk.len();
            assert!(
                body.get(offset..end) == Some(chunk.as_bytes()),
                "echo mismatch at {offset}"
            );
            offset = end;
        }
        assert_eq!(offset, body.len());
        Ok(())
    };
    tokio::try_join!(upload, download)?;
    Ok(())
}

struct Pair {
    client: PeerClientStream,
    server: PeerServerStream,
}

impl Pair {
    async fn write(&mut self, case: Case, bytes: &'static [u8]) -> Result<(), PeerTransportError> {
        let data = Bytes::from_static(bytes);
        match case {
            Case::Requests(_) => self.client.send_chunk(data).await,
            Case::Responses(_) => self.server.send_chunk(data).await,
            _ => unreachable!(),
        }
    }
}

impl Drop for Pair {
    fn drop(&mut self) {
        self.client.cancel();
        self.server.cancel();
    }
}

fn one_connection(stats: &PeerServerDiagnostics) -> PeerServerConnectionStats {
    let mut connections = stats.snapshot().connections;
    assert_eq!(connections.len(), 1);
    connections.pop().unwrap()
}

async fn stalled(
    case: Case,
    link: &PeerConnectionHandle,
    stats: &PeerServerDiagnostics,
    accepted: &mut mpsc::Receiver<PeerServerStream>,
    release: &CancellationToken,
) -> TestResult {
    // Admit all headers first. Once writers start, a broken connection-level
    // window could otherwise block setup before we exercise the final slot.
    let mut pairs = Vec::with_capacity(UNREAD);
    for _ in 0..UNREAD {
        let mut client = link.open(post("stall")).await?;
        let mut server = accepted.recv().await.ok_or("listener stopped")?;
        if matches!(case, Case::Responses(_)) {
            client.finish().await?;
            assert!(server.recv_chunk().await?.is_none());
            server.send_response(Response::new(())).await?;
            assert_eq!(client.recv_response().await?.status(), StatusCode::OK);
        }
        pairs.push(Pair { client, server });
    }

    // Every writer makes progress before any writer can consume a second
    // chunk. In the second pair of cases consume the small prefix and
    // then stop reading. The large-prefix case is tested separately.
    for pair in &mut pairs {
        pair.write(case, WRITE).await?;
    }
    if matches!(case, Case::Requests(true) | Case::Responses(true)) {
        for pair in &mut pairs {
            let mut received = 0;
            while received < WRITE.len() {
                let chunk = match case {
                    Case::Requests(_) => pair.server.recv_chunk().await?,
                    Case::Responses(_) => pair.client.recv_chunk().await?,
                    _ => unreachable!(),
                }
                .ok_or("early end of held stream")?;
                assert_eq!(chunk.as_bytes(), &WRITE[received..received + chunk.len()]);
                received += chunk.len();
            }
        }
    }
    let writers = select_all(pairs.iter_mut().map(|pair| {
        Box::pin(async move {
            // At capacity 127 maximum-size pending sends leave just 64 KiB
            // for the sibling's upload and response together.
            const FULL: &[u8] = &[17; 64 * 1024];
            for _ in 0..(8 * 1024 * 1024 / FULL.len()) {
                pair.write(case, FULL).await?;
            }
            Ok::<_, PeerTransportError>(())
        })
    }));

    let sibling = async {
        let before = one_connection(stats);
        assert_eq!(before.accepted_streams, UNREAD as u64);
        assert_eq!(before.active_streams, UNREAD as u64);
        timeout(Duration::from_secs(5), exchange(link, &payload(256)))
            .await
            .map_err(|_| format!("live sibling blocked by unread {case:?} streams"))??;
        // A client can observe EOF just before the handler records completion.
        loop {
            let after = one_connection(stats);
            assert_eq!(after.connection_id, before.connection_id);
            assert_eq!(after.accepted_streams, UNREAD as u64 + 1);
            assert_eq!((after.cancelled_streams, after.error_streams), (0, 0));
            if after.completed_streams == 1 && after.active_streams == UNREAD as u64 {
                break;
            }
            tokio::task::yield_now().await;
        }
        TestResult::Ok(())
    };

    // Bias guarantees select_all polls every writer to Pending before
    // starting the sibling. Any return is a failure, including a stream
    // that accepted more than its entire unread window.
    tokio::select! {
        biased;
        (result, index, _) = writers => return Err(format!("{case:?} writer {index} exited early: {result:?}").into()),
        result = sibling => result?,
    }
    drop(pairs);
    release.cancel();
    loop {
        let after = one_connection(stats);
        if after.available_stream_permits == UNREAD + 1 && after.active_streams == 0 {
            break;
        }
        sleep(Duration::from_millis(1)).await;
    }
    assert_eq!(link.body_bytes_charged(), 0);
    // After resets the same connection must be reusable.
    exchange(link, &payload(256)).await?;
    assert_eq!(one_connection(stats).accepted_streams, UNREAD as u64 + 2);
    Ok(())
}

async fn measure(link: &PeerConnectionHandle, rtt: u64) -> TestResult {
    let widths = if rtt >= 70 {
        &[4096][..]
    } else {
        &[4, 64, 256, 1024, 4096][..]
    };
    for &kib in widths {
        let body = payload(kib);
        exchange(link, &body).await?;
        for wave in 0..if rtt >= 70 { 3 } else { 6 } {
            let start = Instant::now();
            exchange(link, &body).await?;
            let ms = start.elapsed().as_secs_f64() * 1000.0;
            eprintln!("ECHO kib={kib} rtt={rtt} wave={wave} ms={ms:.3}");
        }
    }
    Ok(())
}

// One paused response used to leave enough space for a sibling, but
// two could consume every byte above the guaranteed per-stream shares.
// Keep both open after draining them to check that FIN is not required.
async fn paused_bulk(
    link: &PeerConnectionHandle,
    stats: &PeerServerDiagnostics,
    release: &CancellationToken,
) -> TestResult {
    let body = payload(4096);
    let mut held = Vec::with_capacity(2);
    let mut connection = None;
    for step in 0..3 {
        if step < 2 {
            let mut stream = link.open(post("bulk")).await?;
            stream.finish().await?;
            assert_eq!(stream.recv_response().await?.status(), StatusCode::OK);
            connection.get_or_insert(one_connection(stats).connection_id);
            held.push((stream, 0));
        }
        let target = if step < 2 { 512 * 1024 } else { body.len() };
        for (stream, received) in &mut held {
            let (start, mut reads) = (*received, 0);
            while *received < target {
                let chunk = stream.recv_chunk().await?.ok_or("short bulk response")?;
                let end = *received + chunk.len();
                assert_eq!(chunk.as_bytes(), &body[*received..end]);
                *received = end;
                reads += 1;
                // Much has arrived during the pause. A read for every packet
                // would bring less than 12 KiB here.
                assert!(
                    !cfg!(feature = "joined-relay-reads")
                        || start == 0
                        || reads != 8
                        || end - start >= 64 * 1024,
                    "8 reads of waiting data brought {} bytes",
                    end - start
                );
            }
        }
        // Allow five injected round trips for advertised credit to fill.
        sleep(Duration::from_millis(400)).await;
        let start = Instant::now();
        timeout(Duration::from_secs(5), exchange(link, &body))
            .await
            .map_err(|_| "bulk readers monopolized peer credit")??;
        eprintln!(
            "BULK_SIBLING held={} read={target} elapsed={:?}",
            held.len(),
            start.elapsed()
        );
        let live = one_connection(stats);
        assert_eq!(Some(live.connection_id), connection);
        assert!(live.active_streams >= held.len() as u64);
    }
    release.cancel();
    for (mut stream, _) in held {
        assert!(stream.recv_chunk().await?.is_none());
    }
    exchange(link, &body[..4096]).await?;
    assert_eq!(one_connection(stats).accepted_streams, 6);
    Ok(())
}

// Whoever sends goes away in the middle of a write that the unread stream
// can't take whole. That ends its own stream and nothing else on the link.
async fn dropped_write(
    response: bool,
    link: &PeerConnectionHandle,
    stats: &PeerServerDiagnostics,
    accepted: &mut mpsc::Receiver<PeerServerStream>,
) -> TestResult {
    exchange(link, WRITE).await?;
    let connection = one_connection(stats).connection_id;
    let mut client = link.open(post("stall")).await?;
    let mut server = accepted.recv().await.ok_or("listener stopped")?;
    if response {
        client.finish().await?;
        assert!(server.recv_chunk().await?.is_none());
        server.send_response(Response::new(())).await?;
        assert_eq!(client.recv_response().await?.status(), StatusCode::OK);
    }
    let block = Bytes::from_static(&[7; 64 * 1024]);
    let sending = async {
        for _ in 0..(8 * 1024 * 1024 / block.len()) {
            if response {
                server.send_chunk(block.clone()).await?;
            } else {
                client.send_chunk(block.clone()).await?;
            }
        }
        Ok::<_, PeerTransportError>(())
    };
    assert!(
        timeout(Duration::from_millis(300), sending).await.is_err(),
        "an unread stream took the whole body"
    );
    // Drop only the half that was sending, then read what did arrive.
    let ended = timeout(Duration::from_secs(5), async {
        if response {
            drop(server);
            while client.recv_chunk().await?.is_some() {}
        } else {
            let (sender, _receiver) = client.split();
            drop(sender);
            while server.recv_chunk().await?.is_some() {}
        }
        Ok::<_, PeerTransportError>(())
    })
    .await?;
    assert!(ended.is_err(), "half a body looked like a whole one");
    exchange(link, WRITE).await?;
    assert_eq!(one_connection(stats).connection_id, connection);
    Ok(())
}

// Cancel the write future after *observing* a prefix. Keep the stream
// object alive so its own Drop cannot reset the buffered frame for us.
async fn cancelled_data(
    response: bool,
    link: &PeerConnectionHandle,
    stats: &PeerServerDiagnostics,
    accepted: &mut mpsc::Receiver<PeerServerStream>,
) -> TestResult {
    let mut client = link.open(post("stall")).await?;
    let mut server = accepted.recv().await.ok_or("listener stopped")?;
    let before = one_connection(stats);
    assert_eq!((before.accepted_streams, before.active_streams), (1, 1));
    let frame = Bytes::from_static(&[0x5a; 64 * 1024]);
    let first = if response {
        client.finish().await?;
        assert!(server.recv_chunk().await?.is_none());
        server.send_response(Response::new(())).await?;
        assert_eq!(client.recv_response().await?.status(), StatusCode::OK);
        tokio::select! {
            result = server.send_chunk(frame) => panic!("response did not block: {result:?}"),
            chunk = client.recv_chunk() => chunk?,
        }
    } else {
        tokio::select! {
            result = client.send_chunk(frame) => panic!("request did not block: {result:?}"),
            chunk = server.recv_chunk() => chunk?,
        }
    }
    .ok_or("missing DATA prefix")?;
    assert!((1..=8 * 1024).contains(&first.len()));
    assert_eq!(first.as_bytes(), &WRITE[..first.len()]);
    drop(first);
    assert_eq!(link.body_bytes_charged(), 0);
    timeout(Duration::from_secs(5), async {
        loop {
            let received = if response {
                client.recv_chunk().await
            } else {
                server.recv_chunk().await
            };
            match received {
                Ok(Some(_)) => continue,
                Err(PeerTransportError::H3(message))
                    if message.contains("H3_REQUEST_CANCELLED") =>
                {
                    break;
                }
                other => panic!("expected a stream reset after cancelling DATA, got {other:?}"),
            }
        }
    })
    .await
    .map_err(|_| "pending DATA remained buffered after cancellation")?;
    // The listener tracks the handler, which is still waiting for release.
    // A reset on the wire alone must not record a terminal handler outcome.
    let reset = one_connection(stats);
    assert_eq!(reset.connection_id, before.connection_id);
    assert_eq!((reset.active_streams, reset.completed_streams), (1, 0));
    assert_eq!((reset.error_streams, reset.cancelled_streams), (0, 0));
    if response {
        assert!(reset.frame_tx_reset_stream > before.frame_tx_reset_stream);
    } else {
        assert!(reset.frame_rx_reset_stream > before.frame_rx_reset_stream);
    }
    exchange(link, &WRITE[..4096]).await?;
    assert_eq!(one_connection(stats).connection_id, before.connection_id);
    assert_eq!(link.body_bytes_charged(), 0);
    drop((client, server));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelling_partial_request_data_resets_before_stream_drop() -> TestResult {
    run(Case::CancelledData(false)).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelling_partial_response_data_resets_before_stream_drop() -> TestResult {
    run(Case::CancelledData(true)).await
}

// An unfinished HEADERS frame must be reset on drop. The custom body
// window leaves a valid response header pending until the client reads.
async fn dropped_head(
    link: &PeerConnectionHandle,
    stats: &PeerServerDiagnostics,
    accepted: &mut mpsc::Receiver<PeerServerStream>,
) -> TestResult {
    let mut client = link.open(post("stall")).await?;
    client.finish().await?;
    let mut server = accepted.recv().await.ok_or("listener stopped")?;
    assert!(server.recv_chunk().await?.is_none());
    let connection = one_connection(stats).connection_id;
    let response = Response::builder()
        .header("x-fixture", "x".repeat(8 * 1024))
        .body(())?;
    assert!(
        timeout(Duration::from_millis(300), server.send_response(response))
            .await
            .is_err()
    );
    drop(server);
    assert!(
        timeout(Duration::from_secs(5), client.recv_response())
            .await?
            .is_err()
    );
    exchange(link, &WRITE[..256]).await?;
    assert_eq!(one_connection(stats).connection_id, connection);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dropped_response_head_leaves_the_link_open() -> TestResult {
    run(Case::DroppedHead).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn single_owner_handoff_reuses_credit_through_both_ends_of_stream() -> TestResult {
    run(Case::OwnedChunks).await
}

async fn owned_chunks(
    link: &PeerConnectionHandle,
    accepted: &mut mpsc::Receiver<PeerServerStream>,
) -> TestResult {
    let (mut upload, mut download) = link.open(post("stall")).await?.split();
    let (mut reply, mut request) = accepted.recv().await.ok_or("listener stopped")?.split();
    // Cross the 256 KiB stream budget several times in both directions.
    let body = payload(1024);
    let send = async {
        upload.send_chunked(&body).await?;
        upload.finish().await
    };
    let echo = async {
        reply.send_response(Response::new(())).await?;
        while let Some(chunk) = request.recv_owned_chunk().await? {
            reply.send_chunk(chunk.into_bytes()).await?;
        }
        reply.finish().await
    };
    let read = async {
        assert_eq!(download.recv_response().await?.status(), StatusCode::OK);
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut offset = 0;
        while let Some(chunk) = download.recv_owned_chunk_until(deadline).await? {
            let bytes = chunk.into_bytes();
            let end = offset + bytes.len();
            assert_eq!(body.get(offset..end), Some(bytes.as_ref()));
            offset = end;
        }
        assert_eq!(offset, body.len());
        Ok::<_, PeerTransportError>(())
    };
    tokio::try_join!(send, echo, read)?;
    Ok(())
}

async fn retained_charge(client: &PeerClient, link: &PeerConnectionHandle) -> TestResult {
    async fn available(client: &PeerClient) -> usize {
        let stats = client.pool_stats().await;
        assert_eq!(stats.pooled_connections.len(), 1);
        stats.pooled_connections[0].available_stream_permits
    }

    let limit = available(client).await;
    for send_first in [false, true] {
        let mut stream = link.open(post("echo")).await?;
        stream.send_chunk(Bytes::from_static(b"x")).await?;
        stream.finish().await?;
        assert_eq!(stream.recv_response().await?.status(), StatusCode::OK);
        let (send, mut recv) = stream.split();
        let held = recv
            .recv_owned_chunk_until(Instant::now() + Duration::from_secs(5))
            .await?
            .ok_or("missing echoed byte")?;
        assert_eq!(held.as_ref(), b"x");
        assert!(recv.recv_chunk().await?.is_none());
        assert_eq!(available(client).await, limit - 1);
        if send_first {
            drop(send);
            assert_eq!(available(client).await, limit - 1);
            drop(recv);
        } else {
            drop(recv);
            assert_eq!(available(client).await, limit - 1);
            drop(send);
        }
        assert_eq!(available(client).await, limit);
        assert_eq!(link.body_bytes_charged(), 1);
        exchange(link, b"still usable").await?;
        assert_eq!(available(client).await, limit);
        assert_eq!(link.body_bytes_charged(), 1);
        if send_first {
            let shared = held.into_shared();
            let copy = shared.clone();
            drop(shared);
            assert_eq!(link.body_bytes_charged(), 1);
            assert_eq!(copy.as_ref(), b"x");
            drop(copy);
        } else {
            let transferred = held.into_bytes();
            assert_eq!(link.body_bytes_charged(), 0);
            assert_eq!(transferred.as_ref(), b"x");
        }
        assert_eq!(link.body_bytes_charged(), 0);
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retained_frames_do_not_hold_stream_admission_after_both_halves_drop() -> TestResult {
    run(Case::RetainedCharge).await
}

async fn run(case: Case) -> TestResult {
    let mut limits = PeerTransportLimits::default();
    assert_eq!(limits.max_streams_per_connection, UNREAD + 1);
    assert_eq!(limits.max_connection_body_bytes, 8 * 1024 * 1024);
    assert_eq!(limits.max_stream_body_bytes, 256 * 1024);
    assert_eq!(limits.max_chunk_bytes, 64 * 1024);
    if matches!(case, Case::DroppedHead) {
        limits.max_chunk_bytes = 1024;
        limits.max_stream_body_bytes = 1024;
    }
    let mut client_limits = limits.clone();
    if let Case::CancelledData(response) = case {
        // A single frame cannot complete before the receiver consumes it.
        let receiver = if response {
            &mut client_limits
        } else {
            &mut limits
        };
        receiver.max_chunk_bytes = 8 * 1024;
        receiver.max_stream_body_bytes = 8 * 1024;
    }
    let (client, ingress, endpoint, pins) = endpoints(&limits, &client_limits)?;
    let address = endpoint.local_addr()?;
    let delay = match case {
        Case::PausedBulk => Some(peer_delay::start(ingress, address, 80)),
        Case::Timing(rtt) if rtt > 0 => Some(peer_delay::start(ingress, address, rtt)),
        _ => None,
    };
    let destination = PeerDestination::new(delay.as_ref().map_or(address, |d| d.address), NAME);
    let (tx, mut accepted) = mpsc::channel(1);
    let shutdown = CancellationToken::new();
    let finished = CancellationToken::new();
    let release = finished.clone();
    let handler = move |_: TlsIdentity, req: Request<()>, mut stream: PeerServerStream| {
        let tx = tx.clone();
        let release = release.clone();
        async move {
            if req.uri().path() == "/stall" {
                // The test drives both writers directly so the first failed
                // response write is as observable as a failed request write.
                tx.send(stream)
                    .await
                    .map_err(|_| PeerTransportError::Cancelled)?;
                release.cancelled().await;
                return Ok(());
            }
            if req.uri().path() == "/bulk" {
                assert!(stream.recv_chunk().await?.is_none());
                stream.send_response(Response::new(())).await?;
                stream.send_chunked(&payload(4096)).await?;
                release.cancelled().await;
                return stream.finish().await;
            }
            stream.send_response(Response::new(())).await?;
            while let Some(chunk) = stream.recv_chunk().await? {
                stream.send_chunk(chunk.into_bytes()).await?;
            }
            stream.finish().await
        }
    };
    let server = PeerServer::new(
        endpoint,
        pins,
        limits,
        |_: &TlsIdentity, _: &Request<()>| true,
        handler,
    )?;
    let stats = server.diagnostics();
    let mut serving = std::pin::pin!(server.serve(shutdown.clone()));
    let exercise = async {
        let link = client.connect(destination).await?;
        match case {
            Case::Timing(rtt) => measure(&link, rtt).await,
            Case::RetainedCharge => retained_charge(&client, &link).await,
            Case::OwnedChunks => {
                let result = owned_chunks(&link, &mut accepted).await;
                finished.cancel();
                result?;
                assert_eq!(link.body_bytes_charged(), 0);
                Ok(())
            }
            Case::DroppedHead => {
                let result = dropped_head(&link, &stats, &mut accepted).await;
                finished.cancel();
                result
            }
            Case::PausedBulk => paused_bulk(&link, &stats, &finished).await,
            Case::CancelledData(response) => {
                let result = cancelled_data(response, &link, &stats, &mut accepted).await;
                finished.cancel();
                result?;
                // Both handlers return Ok, including the one whose stream
                // was passed to the test. Wait for both leases to return.
                loop {
                    let after = one_connection(&stats);
                    assert_eq!(after.accepted_streams, 2);
                    assert_eq!((after.error_streams, after.cancelled_streams), (0, 0));
                    if after.completed_streams == 2
                        && after.active_streams == 0
                        && after.available_stream_permits == after.max_stream_permits
                    {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
                Ok(())
            }
            Case::Dropped(response) => {
                let result = dropped_write(response, &link, &stats, &mut accepted).await;
                finished.cancel();
                result
            }
            _ => stalled(case, &link, &stats, &mut accepted, &finished).await,
        }
    };
    let deadline = if matches!(case, Case::Timing(_)) {
        150
    } else {
        30
    };
    let outcome = tokio::select! {
        early = &mut serving => return Err(format!("server exited early: {early:?}").into()),
        outcome = timeout(Duration::from_secs(deadline), exercise) => outcome,
    };
    shutdown.cancel();
    let (closed, joined) = timeout(Duration::from_secs(5), async {
        tokio::join!(client.shutdown(), serving)
    })
    .await?;
    outcome??;
    closed?;
    joined?;
    if let Some(delay) = delay {
        delay.stop();
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_large_paused_then_quiet_response_leaves_room_for_a_sibling() -> TestResult {
    run(Case::PausedBulk).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_dropped_during_a_write_leaves_the_link_open() -> TestResult {
    run(Case::Dropped(false)).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_response_dropped_during_a_write_leaves_the_link_open() -> TestResult {
    run(Case::Dropped(true)).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unread_requests_leave_room_for_a_sibling() -> TestResult {
    run(Case::Requests(false)).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn paused_requests_leave_room_for_a_sibling() -> TestResult {
    run(Case::Requests(true)).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unread_responses_leave_room_for_a_sibling() -> TestResult {
    run(Case::Responses(false)).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn paused_responses_leave_room_for_a_sibling() -> TestResult {
    run(Case::Responses(true)).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "prints validated HTTP/3 echo timings through loopback delay profiles"]
async fn warm_echo_timings() -> TestResult {
    for rtt in [0, 3, 10] {
        run(Case::Timing(rtt)).await?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "manual bulk transfer probe over longer delay profiles"]
async fn distant_echo_timings() -> TestResult {
    for rtt in [70, 200] {
        run(Case::Timing(rtt)).await?;
    }
    Ok(())
}

/// Task row MPATH-09: what readers that stop after one read of each stream
/// have taken out of flow control. Exits get one packet for each stream, also
/// when many of them do it together. Only a link between relays joins the
/// packets that wait, up to the bound that one read has.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn readers_that_stop_hold_one_packet_unless_reads_are_joined() -> TestResult {
    use h3::quic::RecvStream as _;
    use std::future::poll_fn;
    const STREAMS: usize = 64;
    const PACKET: usize = 1_472;

    let limits = PeerTransportLimits::default();
    let block = Bytes::from(vec![7; 4 << 20]);
    let mut held = Vec::new();
    for (connections, joined) in [(1, false), (8, false), (1, true)] {
        let (client, _, server, _) = quic_endpoints(&limits, &limits)?;
        let address = server.local_addr()?;
        let mut links = Vec::new();
        let mut total = 0;
        for _ in 0..connections {
            let dial = client.connect(address, NAME)?;
            let accept = async {
                match server.accept().await {
                    Some(incoming) => incoming.await,
                    None => Err(quinn::ConnectionError::LocallyClosed),
                }
            };
            let (link, accepted) = tokio::try_join!(dial, accept)?;
            let mut writers = tokio::task::JoinSet::new();
            for _ in 0..STREAMS {
                let (mut send, _) = link.open_bi().await?;
                // More than a stream may send ahead: the write stays open.
                let block = block.clone();
                writers.spawn(async move { send.write_all(&block).await });
            }
            let mut quic = h3_quinn::Connection::new(accepted);
            if joined {
                quic = quic.with_joined_reads(limits.max_chunk_bytes);
            }
            let mut streams = Vec::new();
            for _ in 0..STREAMS {
                let accept = poll_fn(|cx| {
                    <h3_quinn::Connection as h3::quic::Connection<Bytes>>::poll_accept_bidi(
                        &mut quic, cx,
                    )
                });
                streams.push(accept.await?);
            }
            sleep(Duration::from_millis(100)).await;
            for stream in &mut streams {
                let read = poll_fn(|cx| stream.poll_data(cx)).await?.ok_or("no data")?;
                let most = if joined {
                    h3_quinn::MAX_JOINED_BYTES.min(limits.max_chunk_bytes)
                } else {
                    PACKET
                };
                assert!(read.len() <= most, "{} bytes in one read", read.len());
                total += read.len();
            }
            links.push((link, quic, streams, writers));
        }
        held.push(total / connections);
        for (link, ..) in &links {
            link.close(0_u32.into(), b"done");
        }
    }
    // Eight connections hold eight times what one does, and no more.
    assert!(held[1] <= held[0] * 11 / 10, "{held:?}");
    assert!(held[2] > 4 * held[0], "nothing was joined: {held:?}");
    Ok(())
}

/// MPATH-09: one packet may itself exceed the receiver's cap. Check the
/// sub-packet reads, uneven boundaries and EOF without sending a full batch.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn joined_reads_never_exceed_the_limit_or_wait_for_a_batch() -> TestResult {
    use h3::quic::RecvStream as _;
    use std::future::poll_fn;
    let limits = PeerTransportLimits::default();
    let (client, _, server, _) = quic_endpoints(&limits, &limits)?;
    let dial = client.connect(server.local_addr()?, NAME)?;
    let accept = async {
        server
            .accept()
            .await
            .ok_or(quinn::ConnectionError::LocallyClosed)?
            .await
    };
    let (link, accepted) = tokio::try_join!(dial, accept)?;
    let mut quic = h3_quinn::Connection::new(accepted);
    let body = payload(65);
    for cap in [512, 1_024, 2_399, 2_400, 8_191, 65_536] {
        quic = quic.with_joined_reads(cap);
        timeout(Duration::from_secs(5), async {
            let (mut send, _recv) = link.open_bi().await?;
            send.write_all(b"x").await?;
            let mut stream = poll_fn(|cx| {
                <h3_quinn::Connection as h3::quic::Connection<Bytes>>::poll_accept_bidi(
                    &mut quic, cx,
                )
            })
            .await?;
            let first = poll_fn(|cx| stream.poll_data(cx)).await?;
            assert_eq!(first, Some(Bytes::from_static(b"x")));
            // The initial flow-control credit can be less than the body.
            let write = async {
                send.write_all(&body).await?;
                send.finish()?;
                TestResult::Ok(())
            };
            let read = async {
                let mut received = 0;
                while let Some(chunk) = poll_fn(|cx| stream.poll_data(cx)).await? {
                    assert!(
                        (1..=cap).contains(&chunk.len()),
                        "limit {cap}, got {}",
                        chunk.len()
                    );
                    let end = received + chunk.len();
                    assert_eq!(chunk, &body[received..end]);
                    received = end;
                }
                assert_eq!(received, body.len());
                assert!(poll_fn(|cx| stream.poll_data(cx)).await?.is_none());
                TestResult::Ok(())
            };
            tokio::try_join!(write, read)?;
            TestResult::Ok(())
        })
        .await??;
    }
    link.close(0_u32.into(), b"done");
    Ok(())
}

/// MPATH-09: Quinn's assembler compacts 2,049 adjacent fragments into
/// one chunk. After a single small read, further bytes must still be in
/// Quinn, charged against its window and subject to the peer's reset.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn compacted_input_stays_under_flow_control_until_the_next_joined_read() -> TestResult {
    use h3::quic::{RecvStream as _, StreamErrorIncoming};
    use std::future::poll_fn;
    const FRAGMENTS: usize = 2_049;
    const SIZE: usize = 100;
    const CAP: usize = 8_191;
    let limits = PeerTransportLimits {
        max_stream_body_bytes: FRAGMENTS * SIZE,
        ..PeerTransportLimits::default()
    };
    let (client, _, server, _) = quic_endpoints(&limits, &limits)?;
    let exercise = async {
        let dial = client.connect(server.local_addr()?, NAME)?;
        let accept = async {
            server
                .accept()
                .await
                .ok_or(quinn::ConnectionError::LocallyClosed)?
                .await
        };
        let (link, accepted) = tokio::try_join!(dial, accept)?;
        // One frame at a time, so the sender cannot coalesce our writes.
        let fill = || async {
            let (mut send, recv) = link.open_bi().await?;
            for _ in 0..FRAGMENTS {
                let frames = accepted.stats().frame_rx.stream;
                send.write_all(&[7; SIZE]).await?;
                while accepted.stats().frame_rx.stream == frames {
                    tokio::task::yield_now().await;
                }
            }
            TestResult::Ok((send, recv))
        };
        // Confirm the same input really does produce an oversized chunk.
        let (mut probe, _reply) = fill().await?;
        let (_response, mut raw) = accepted.accept_bi().await?;
        let compact = raw
            .read_chunk(usize::MAX, true)
            .await?
            .ok_or("missing probe")?;
        assert!(
            compact.bytes.len() > 64 * 1_024,
            "probe only got {} bytes",
            compact.bytes.len()
        );
        probe.finish()?;
        while raw.read_chunk(usize::MAX, true).await?.is_some() {}
        probe.stopped().await?;

        let mut quic = h3_quinn::Connection::new(accepted.clone()).with_joined_reads(CAP);
        let (mut send, _reply) = fill().await?;
        let mut stream = poll_fn(|cx| {
            <h3_quinn::Connection as h3::quic::Connection<Bytes>>::poll_accept_bidi(&mut quic, cx)
        })
        .await?;
        let first = poll_fn(|cx| stream.poll_data(cx))
            .await?
            .ok_or("missing batch")?;
        assert_eq!(first.len(), CAP);
        assert!(first.iter().all(|&byte| byte == 7));
        // CAP is below the window's 1/8 update threshold. Consuming the
        // entire compacted chunk would let the sender write again.
        assert!(
            timeout(Duration::from_millis(100), send.write(b"x"))
                .await
                .is_err()
        );
        let resets = accepted.stats().frame_rx.reset_stream;
        send.reset(73_u32.into())?;
        while accepted.stats().frame_rx.reset_stream == resets {
            tokio::task::yield_now().await;
        }
        assert!(matches!(
            poll_fn(|cx| stream.poll_data(cx)).await,
            Err(StreamErrorIncoming::StreamTerminated { error_code: 73 })
        ));

        let (mut send, _reply) = link.open_bi().await?;
        send.write_all(&[9; CAP + 1]).await?;
        let mut stream = poll_fn(|cx| {
            <h3_quinn::Connection as h3::quic::Connection<Bytes>>::poll_accept_bidi(&mut quic, cx)
        })
        .await?;
        assert!(poll_fn(|cx| stream.poll_data(cx)).await?.is_some());
        stream.stop_sending(81);
        stream.stop_sending(82);
        assert_eq!(send.stopped().await?, Some(81_u32.into()));
        assert!(poll_fn(|cx| stream.poll_data(cx)).await.is_err());
        link.close(0_u32.into(), b"done");
        TestResult::Ok(())
    };
    timeout(Duration::from_secs(20), exercise).await?
}
