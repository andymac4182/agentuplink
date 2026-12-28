//! An HTTP/1 service can answer while it is still receiving a request.

use super::*;

mod completion;

const EMPTY: &[u8] = b"HTTP/1.1 413 Content Too Large\r\nContent-Length: 0\r\n\r\n";

/// Read the head only. The test decides when the service reads any body.
async fn head(socket: &mut TcpStream, path: &str) {
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n\r\n") {
        assert!(bytes.len() < 16 * 1024);
        bytes.push(socket.read_u8().await.unwrap());
    }
    assert!(bytes.starts_with(format!("POST {path} HTTP/1.1\r\n").as_bytes()));
}

async fn warm(session: &Session, previous: Option<(TcpStream, Body)>) -> TcpStream {
    let answer = session.send(
        Request::post(format!("https://{HOST}/warm"))
            .body(body("ping"))
            .unwrap(),
    );
    let (mut socket, tail) = match previous {
        Some((socket, body)) => (socket, Some(body)),
        None => (session.origin.accept().await.unwrap().0, None),
    };
    head(&mut socket, "/warm").await;
    // Consume the earlier reply with this next request still outstanding.
    if let Some(body) = tail {
        assert!(body.collect().await.unwrap().to_bytes() == "tail");
    }
    let mut bytes = [0; 4];
    socket.read_exact(&mut bytes).await.unwrap();
    assert!(bytes == *b"ping");
    socket
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\npong")
        .await
        .unwrap();
    check_reply(answer).await;
    socket
}

/// Once another request has used the only slot, TCP may still deliver
/// queued bytes. Only a prefix of the one upload may precede EOF.
async fn check_prefix(socket: &mut TcpStream, produced: usize) {
    let mut received = vec![0; PIECE];
    let mut offset = 0;
    loop {
        let expected = piece(offset);
        let mut used = 0;
        while used < expected.len() {
            let n = socket.read(&mut received[used..]).await.unwrap();
            if n == 0 {
                assert!(offset + used > 0 && offset + used < produced);
                return;
            }
            assert!(offset + used + n <= produced);
            assert!(received[used..used + n] == expected[used..used + n]);
            used += n;
        }
        offset += used;
    }
}

enum ReplyBody {
    Empty,
    Complete,
    Drop,
}

async fn first_part(socket: &mut TcpStream, answer: Answer, tail: usize) -> Body {
    // Keep the tail back until the app has consumed the first part.
    let start = format!(
        "HTTP/1.1 413 Content Too Large\r\nContent-Length: {}\r\n\r\npart",
        4 + tail
    );
    socket.write_all(start.as_bytes()).await.unwrap();
    let answer = answer.await.unwrap().unwrap();
    assert_eq!(answer.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(answer.version(), Version::HTTP_2);
    let mut body = answer.into_body();
    let mut got = Vec::new();
    while got.len() < 4 {
        let frame = body.frame().await.unwrap().unwrap().into_data().unwrap();
        got.extend_from_slice(&frame);
    }
    assert!(got == b"part");
    body
}

enum UploadStart {
    BeforeSettings,
    Fresh,
    Reused,
}

async fn early(start: UploadStart, reply: ReplyBody) {
    let (mut session, resume) = match start {
        UploadStart::BeforeSettings => {
            let resume = Arc::new(tokio::sync::Notify::new());
            assert_eq!(crate::share::of_one_app(8), 1);
            let session = Session::connecting(8, Some(resume.clone())).await;
            session.app.welcomed().await.unwrap();
            (session, Some(resume))
        }
        UploadStart::Fresh | UploadStart::Reused => {
            let session = Finish::Cancel.session().await;
            // Exercise cancellation after the opening observer has retired.
            session.app.takes_websockets().await.unwrap();
            (session, None)
        }
    };
    let pooled = if matches!(start, UploadStart::Reused) {
        Some(warm(&session, None).await)
    } else {
        None
    };
    let mut wire = session.up.clone();
    let before = wire.borrow().bytes;
    let (data, mut made) = producer(&wire, before);
    let answer = session.send(upload_request(data));
    if let Some(resume) = resume {
        // A spawned request alone would not prove Hyper had started the upload
        // while the opening observer was still responsible for its tasks.
        made.wait_for(|p| p.produced > 0).await.unwrap();
        assert!(futures_util::poll!(std::pin::pin!(session.app.takes_websockets())).is_pending());
        resume.notify_one();
        session.app.takes_websockets().await.unwrap();
    }
    let mut socket = match pooled {
        Some(socket) => socket,
        None => session.origin.accept().await.unwrap().0,
    };
    head(&mut socket, "/upload").await;
    // A full HTTP/2 window behind an unread, 64 KiB receive buffer.
    wire.wait_for(|seen| seen.bytes - before >= WINDOW)
        .await
        .unwrap();
    made.wait_for(|p| p.produced >= WINDOW).await.unwrap();
    assert!(made.borrow().produced <= MOST_AHEAD);

    match reply {
        ReplyBody::Empty => {
            socket.write_all(EMPTY).await.unwrap();
            let answer = answer.await.unwrap().unwrap();
            assert_eq!(answer.status(), StatusCode::PAYLOAD_TOO_LARGE);
            assert_eq!(answer.version(), Version::HTTP_2);
            assert!(
                answer
                    .into_body()
                    .collect()
                    .await
                    .unwrap()
                    .to_bytes()
                    .is_empty()
            );
        }
        ReplyBody::Complete => {
            // Large enough for the negotiated zstd path. Send the tail
            // only after the decoded first part reached the app.
            let body = first_part(&mut socket, answer, PIECE).await;
            let tail = piece(0);
            socket.write_all(&tail).await.unwrap();
            assert!(body.collect().await.unwrap().to_bytes() == tail);
        }
        ReplyBody::Drop => drop(first_part(&mut socket, answer, 4).await),
    }

    // No wait for producer shutdown and no read or close on the old socket.
    // small() requires a new connection and checks the POST path and body.
    session.small().await;
    cancelled(&mut made).await;
    let progress = *made.borrow();
    assert!(progress.upload_within_limit());
    check_prefix(&mut socket, progress.produced).await;
    session.close().await;
}

#[tokio::test]
async fn early_final_cancels_an_upload_started_before_settings() {
    timeout(LIMIT, early(UploadStart::BeforeSettings, ReplyBody::Empty))
        .await
        .unwrap();
}

#[tokio::test]
async fn early_final_on_a_fresh_service_socket() {
    timeout(LIMIT, early(UploadStart::Fresh, ReplyBody::Empty))
        .await
        .unwrap();
}

#[tokio::test]
async fn early_final_on_a_reused_service_socket() {
    timeout(LIMIT, early(UploadStart::Reused, ReplyBody::Empty))
        .await
        .unwrap();
}

#[tokio::test]
async fn an_early_final_body_reaches_the_app_in_full() {
    timeout(LIMIT, early(UploadStart::Fresh, ReplyBody::Complete))
        .await
        .unwrap();
}

#[tokio::test]
async fn dropping_a_streaming_reply_stops_a_blocked_upload() {
    timeout(LIMIT, early(UploadStart::Reused, ReplyBody::Drop))
        .await
        .unwrap();
}

fn waiting_upload() -> (Request<Body>, oneshot::Sender<()>) {
    let (resume, wait) = oneshot::channel();
    let data = futures_util::stream::once(async move {
        wait.await.map_err(io::Error::other)?;
        Ok::<_, io::Error>(Frame::data(Bytes::from_static(b"ping")))
    });
    let request = Request::post(format!("https://{HOST}/waiting"))
        .header(header::CONTENT_LENGTH, "4")
        .body(StreamBody::new(data).boxed())
        .unwrap();
    (request, resume)
}

/// There is no blocked TCP write here. The driver is waiting for the app.
async fn waiting(cancel: bool) {
    let mut session = Finish::Cancel.session().await;
    let (request, resume) = waiting_upload();
    let answer = session.send(request);
    let mut socket = session.origin.accept().await.unwrap().0;
    head(&mut socket, "/waiting").await;
    let body = first_part(&mut socket, answer, 4).await;
    if cancel {
        drop(body);
        session.small().await;
        assert!(resume.send(()).is_err());
        assert_eq!(socket.read(&mut [0; 1]).await.unwrap(), 0);
    } else {
        // Active exchanges can still stream in both directions. Once all
        // bytes have arrived this socket must remain available for reuse.
        resume.send(()).unwrap();
        let mut sent = [0; 4];
        socket.read_exact(&mut sent).await.unwrap();
        assert!(sent == *b"ping");
        socket.write_all(b"tail").await.unwrap();
        drop(warm(&session, Some((socket, body))).await);
    }
    session.close().await;
}

#[tokio::test]
async fn dropping_the_reply_while_waiting_for_the_upload_releases_the_slot() {
    timeout(LIMIT, waiting(true)).await.unwrap();
}

#[tokio::test]
async fn a_completed_duplex_exchange_can_reuse_its_service_socket() {
    timeout(LIMIT, waiting(false)).await.unwrap();
}

#[tokio::test]
async fn the_machine_releases_a_waiting_upload_even_without_app_cancellation() {
    timeout(LIMIT, async {
        let mut session = Finish::Cancel.session().await;
        let (request, mut resume) = waiting_upload();
        // Bypass Connection::send. Hold the app's response while checking
        // the machine releases the slot on its own at the end of the 413.
        session.app.http.ready().await.unwrap();
        let (answer, mut socket) = tokio::join!(session.app.http.send_request(request), async {
            let mut socket = session.origin.accept().await.unwrap().0;
            head(&mut socket, "/waiting").await;
            socket.write_all(EMPTY).await.unwrap();
            socket
        });
        let answer = answer.unwrap();
        assert_eq!(answer.status(), StatusCode::PAYLOAD_TOO_LARGE);
        session.small().await;
        assert_eq!(socket.read(&mut [0; 1]).await.unwrap(), 0);
        assert!(
            answer
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .is_empty()
        );
        resume.closed().await;
        session.close().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_buffered_last_frame_still_needs_cancellation() {
    use crate::share::{Connector, Shares};
    use hyper_util::{
        client::legacy::{Client, connect::HttpConnector},
        rt::TokioExecutor,
    };

    timeout(LIMIT, async {
        // Exercise just the HTTP/1 leg so HTTP/2 cannot split the last
        // frame. A single frame exceeds both TCP buffers.
        let listener = TcpSocket::new_v4().unwrap();
        listener.set_recv_buffer_size(32 * 1024).unwrap();
        listener.bind(([127, 0, 0, 1], 0).into()).unwrap();
        let origin = listener.listen(2).unwrap();
        let url = format!("http://{}", origin.local_addr().unwrap());
        let mut http = HttpConnector::new();
        http.set_send_buffer_size(Some(32 * 1024));
        let share = Shares::new(8).of(Fingerprint([0; 32]));
        let client = Client::builder(TokioExecutor::new()).build(Connector { http, share });

        let mut payload = Vec::with_capacity(MIB);
        for at in (0..MIB).step_by(PIECE) {
            payload.extend_from_slice(&piece(at));
        }
        let (sent, mut seen) = watch::channel(false);
        let data = Full::new(Bytes::from(payload))
            .map_frame(move |frame| {
                sent.send_replace(true);
                frame
            })
            .map_err(|never| match never {})
            .boxed();
        let request = Request::post(format!("{url}/upload"))
            .header(header::CONTENT_LENGTH, MIB)
            .body(data)
            .unwrap();
        let (answer, mut old) = tokio::join!(crate::upload::to_service(&client, request), async {
            let mut socket = origin.accept().await.unwrap().0;
            head(&mut socket, "/upload").await;
            // The driver has both polled and dropped the body before the 413.
            while seen.changed().await.is_ok() {}
            assert!(*seen.borrow());
            socket.write_all(EMPTY).await.unwrap();
            socket
        });
        let answer = answer.unwrap();
        assert_eq!(answer.status(), StatusCode::PAYLOAD_TOO_LARGE);
        drop(answer);

        let next = Request::post(format!("{url}/next"))
            .body(crate::pass_on::nothing())
            .unwrap();
        let mut answer = client.request(next);
        let mut socket = tokio::select! {
            accepted = origin.accept() => accepted.unwrap().0,
            _ = &mut answer => panic!("no socket for the next request"),
        };
        head(&mut socket, "/next").await;
        socket
            .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
            .await
            .unwrap();
        assert_eq!(answer.await.unwrap().status(), StatusCode::NO_CONTENT);
        check_prefix(&mut old, MIB).await;
    })
    .await
    .unwrap();
}
