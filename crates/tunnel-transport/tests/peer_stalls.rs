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
    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(DnType::CommonName, "stall test CA");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca = CertifiedIssuer::self_signed(params, KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65)?)?;
    let relay = |node: &str| -> TestResult<(String, String, ApprovedPeerPins)> {
        let key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65)?;
        let mut params = CertificateParams::new(vec![NAME.to_owned(), "*.bench.test".to_owned()])?;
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
    let ingress = local.local_addr()?;
    Ok((
        PeerClient::new(local, owner_pins, client_limits.clone())?,
        ingress,
        server,
        client_pins,
    ))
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
    exchange_reporting(link, body, |_| {}).await
}

async fn exchange_reporting(
    link: &PeerConnectionHandle,
    body: &[u8],
    mut progress: impl FnMut(usize),
) -> Result<(), PeerTransportError> {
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
            if end > offset {
                progress(end);
            }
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
            while *received < target {
                let chunk = stream.recv_chunk().await?.ok_or("short bulk response")?;
                let end = *received + chunk.len();
                assert_eq!(chunk.as_bytes(), &body[*received..end]);
                *received = end;
            }
        }
        // Allow five injected round trips for advertised credit to fill.
        sleep(Duration::from_millis(400)).await;
        let start = Instant::now();
        // Require progress while the other readers stay paused. Timing the
        // entire 4 MiB echo also measured host scheduling and link throughput.
        // The enclosing case still has its absolute 30-second deadline.
        let (progress, mut received) = tokio::sync::watch::channel(0);
        let mut echo = std::pin::pin!(exchange_reporting(link, &body, |offset| {
            progress.send_replace(offset);
        }));
        loop {
            tokio::select! {
                result = &mut echo => {
                    result?;
                    break;
                }
                changed = received.changed() => changed?,
                () = sleep(Duration::from_secs(5)) => {
                    return Err(format!("sibling stalled at {} bytes with {} paused streams", *received.borrow(), held.len()).into());
                }
            }
        }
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

/// Run in a fresh process with --exact --ignored --nocapture. Both ends
/// share a process and one endpoint per side. Distinct DNS names force
/// distinct pool entries without creating a socket per connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "manual loopback connection cost measurement"]
async fn connection_cost() -> TestResult {
    let setting = |name: &str, default: usize| {
        std::env::var(name).map_or(default, |v| v.parse().expect("unsigned integer"))
    };
    let count = setting("PEER_LINKS", 64);
    let rounds = setting("PEER_ROUNDS", 500);
    let idle = setting("PEER_IDLE_SECONDS", 12);
    assert!((1..=512).contains(&count) && rounds > 0);
    let limits = PeerTransportLimits {
        max_connections: 512,
        max_destinations: 512,
        ..Default::default()
    };
    let (client, _, endpoint, pins) = endpoints(&limits, &limits)?;
    let address = endpoint.local_addr()?;
    let shutdown = CancellationToken::new();
    let server = PeerServer::new(
        endpoint,
        pins,
        limits,
        |_: &TlsIdentity, _: &Request<()>| true,
        |_: TlsIdentity, _: Request<()>, mut stream: PeerServerStream| async move {
            stream.send_response(Response::new(())).await?;
            while let Some(chunk) = stream.recv_chunk().await? {
                stream.send_chunk(chunk.into_bytes()).await?;
            }
            stream.finish().await
        },
    )?;
    let stats = server.diagnostics();
    let serving = tokio::spawn(server.serve(shutdown.clone()));
    let body = payload(1);
    let mut links = Vec::with_capacity(count);
    for index in 0..count {
        let destination = PeerDestination::new(address, format!("p{index}.bench.test"));
        let link = client.connect(destination).await?;
        exchange(&link, &body).await?;
        links.push(link);
    }
    sleep(Duration::from_millis(500)).await;
    assert_eq!(stats.snapshot().connections.len(), count);
    println!("cost idle links={count}");
    sleep(Duration::from_secs(idle as u64)).await;
    assert_eq!(stats.snapshot().connections.len(), count);
    let mut workers = tokio::task::JoinSet::new();
    println!("cost active");
    let start = Instant::now();
    for link in &links {
        let link = link.clone();
        let body = body.clone();
        workers.spawn(async move {
            for _ in 0..rounds {
                exchange(&link, &body).await?;
            }
            Ok::<_, PeerTransportError>(())
        });
    }
    while let Some(result) = workers.join_next().await {
        result??;
    }
    let elapsed = start.elapsed().as_secs_f64();
    println!("cost done echoes={} seconds={elapsed:.6}", count * rounds);
    assert_eq!(stats.snapshot().connections.len(), count);
    drop(links);
    shutdown.cancel();
    client.shutdown().await?;
    serving.await??;
    Ok(())
}

/// Run in a fresh release process with --exact --ignored --nocapture.
/// PEER_LINKS counts real QUIC connections using one UDP endpoint per side
/// and one authenticated test identity per side. This exercises the private
/// peer transport only. It does not simulate full device sessions.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "sustained HTTP/3 peer capacity, needs several GiB at the default 20,000 links"]
async fn sustained_peer_capacity() -> TestResult {
    use mesh_test_support::capacity::{Load, Population};

    let load = Load::configured()?;
    let limits = PeerTransportLimits {
        max_connections: load.links(),
        max_destinations: load.links(),
        ..Default::default()
    };
    let (client, _, endpoint, pins) = endpoints(&limits, &limits)?;
    let address = endpoint.local_addr()?;
    let shutdown = CancellationToken::new();
    let server = PeerServer::new(
        endpoint.clone(),
        pins,
        limits,
        |_: &TlsIdentity, _: &Request<()>| true,
        |_: TlsIdentity, _: Request<()>, mut stream: PeerServerStream| async move {
            stream.send_response(Response::new(())).await?;
            while let Some(chunk) = stream.recv_chunk().await? {
                stream.send_chunk(chunk.into_bytes()).await?;
            }
            stream.finish().await
        },
    )?;
    let stats = server.diagnostics();
    let serving = tokio::spawn(server.serve(shutdown.clone()));
    let outcome = load
        .run(
            |index| {
                let client = client.clone();
                let destination = PeerDestination::new(address, format!("p{index}.bench.test"));
                async move { client.connect(destination).await }
            },
            |link, body| async move { exchange(&link, &body).await },
            || {
                let rows = stats.snapshot().connections;
                Population {
                    open: endpoint.open_connections(),
                    accepted_handshakes: endpoint.stats().accepted_handshakes,
                    registered: rows.len(),
                    failed_streams: rows
                        .iter()
                        .map(|row| row.error_streams + row.cancelled_streams)
                        .sum(),
                }
            },
        )
        .await;
    shutdown.cancel();
    let (closed, joined) = tokio::join!(client.shutdown(), serving);
    outcome?;
    closed?;
    joined??;
    Ok(())
}
