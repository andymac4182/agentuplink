//! Optional loopback observations with no timing threshold for improvement.

use std::time::Instant;

use super::*;

// Hold the HTTP/1 leg constant. Each sample connects to the service anew,
// even when it reuses the WebSocket, TLS and HTTP/2 connection.
async fn echo_once(socket: TcpStream, seen: Seen) -> io::Result<()> {
    let echo = service_fn(move |request: Request<Incoming>| {
        seen.requests.fetch_add(1, Ordering::SeqCst);
        async move {
            let bytes = http_body_util::Limited::new(request.into_body(), 64)
                .collect()
                .await
                .map_err(io::Error::other)?
                .to_bytes();
            Ok::<_, io::Error>(Response::new(Full::new(bytes)))
        }
    });
    http1::Builder::new()
        .keep_alive(false)
        .serve_connection(TokioIo::new(socket), echo)
        .await
        .map_err(io::Error::other)
}

/// Exclude enrollment. Time through the complete first reply because the
/// app can send its first request before the machine's welcome arrives.
async fn reuse() {
    let home = Home::with(echo_once).await;
    let key = home.approved().await;
    let before = home.requests();
    for pair in 1..=3 {
        let (app, machine) = duplex(1 << 16);
        let served = home.serve(machine);
        let first = format!("first-{pair}");
        let next = format!("again-{pair}");

        let start = Instant::now();
        let mut app = open(app, home.machine.fingerprint(), &key, None)
            .await
            .unwrap();
        assert!(ask(&mut app, &first).await.unwrap() == first);
        let cold_us = start.elapsed().as_micros();

        let start = Instant::now();
        assert!(ask(&mut app, &next).await.unwrap() == next);
        let warm_us = start.elapsed().as_micros();
        drop(app);
        assert!(matches!(served.await.unwrap(), Ended::Closed));
        eprintln!("sealed pair={pair} cold_us={cold_us} warm_us={warm_us}");
    }
    assert_eq!(home.requests() - before, 6);
}

async fn siblings(
    session: &mut Session,
    sockets: &mut (Socket, Socket),
    direction: &str,
    phase: &str,
    id: u8,
) {
    let start = Instant::now();
    let http = async {
        session.small().await;
        start.elapsed().as_micros()
    };
    let websocket = async {
        // Mask the client's one-byte PING. The service echoes its ID in a PONG.
        let (app, service) = sockets;
        let mask = 0x70 + id;
        let ping = [0x89, 0x81, mask, 11, 22, 33, id ^ mask];
        check_frame(app, service, &ping).await;
        check_frame(service, app, &[0x8a, 1, id]).await;
        start.elapsed().as_micros()
    };
    let (http_us, ws_us) = tokio::join!(http, websocket);
    eprintln!("sealed direction={direction} phase={phase} http_us={http_us} ws_us={ws_us}");
}

async fn drain_with_siblings<B>(
    session: &mut Session,
    sockets: &mut (Socket, Socket),
    body: B,
    made: &mut watch::Receiver<Progress>,
    direction: &str,
    id: u8,
) where
    B: HttpBody<Data = Bytes> + Unpin,
    B::Error: std::error::Error + Send + Sync + 'static,
{
    siblings(session, sockets, direction, "paused", id).await;
    let paused = made.borrow().produced;
    assert!(paused <= MOST_AHEAD);

    // Wait for fresh production as the first window drains. Hold the
    // remaining bytes until both siblings have completed on this connection.
    let resumed = async {
        made.wait_for(|p| p.produced > paused)
            .await
            .expect("no more data");
        siblings(session, sockets, direction, "resuming", id + 1).await;
    };
    let mut read = StreamReader::new(body.map_err(io::Error::other).into_data_stream());
    tokio::join!(check_range(&mut read, 0..WINDOW), resumed);
    check_range(&mut read, WINDOW..LENGTH).await;
    assert_eq!(made.borrow().produced, LENGTH);
}

async fn bulk() {
    // The same inner WebSocket spans a large POST and its large reply.
    let mut session = Finish::Resume.session().await;
    let mut sockets = inner_websocket(&mut session).await;

    let wire = session.up.clone();
    let before = wire.borrow().bytes;
    let (data, mut made) = producer(&wire, before);
    let request = Request::post(format!("https://{HOST}/bulk"))
        .header(header::CONTENT_ENCODING, "identity")
        .header(header::CONTENT_LENGTH, LENGTH)
        .body(data)
        .unwrap();
    let (request, reply, answer) = session.start(request).await;
    Finish::Resume
        .paused(&mut session, &mut made, wire, before)
        .await;
    drain_with_siblings(
        &mut session,
        &mut sockets,
        request.into_body(),
        &mut made,
        "upload",
        1,
    )
    .await;
    let upload = *made.borrow();
    assert!(upload.upload_within_limit());

    let wire = session.down.clone();
    let before = wire.borrow().bytes;
    let (data, mut made) = producer(&wire, before);
    reply
        .send(
            Response::builder()
                .header(header::CONTENT_ENCODING, "identity")
                .header(header::CONTENT_LENGTH, LENGTH)
                .body(data)
                .unwrap(),
        )
        .unwrap();
    let answer = answer.await.unwrap().unwrap();
    assert_eq!(answer.status(), StatusCode::OK);
    assert_eq!(answer.version(), Version::HTTP_2);
    Finish::Resume
        .paused(&mut session, &mut made, wire, before)
        .await;
    drain_with_siblings(
        &mut session,
        &mut sockets,
        answer.into_body(),
        &mut made,
        "download",
        3,
    )
    .await;
    drop(sockets);
    session.small().await;
    session.close().await;
    eprintln!(
        "sealed complete bytes_per_direction={LENGTH} upload_peak_lead={}",
        upload.peak_lead
    );
}

#[tokio::test]
#[ignore = "optional synthetic sealed connection timings"]
async fn reuse_and_sibling_progress() {
    timeout(Duration::from_secs(30), async {
        reuse().await;
        bulk().await;
    })
    .await
    .expect("sealed loopback probe timed out");
}
