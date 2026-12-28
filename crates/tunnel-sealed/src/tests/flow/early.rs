//! An HTTP/1 service can answer while it is still receiving a request.

use super::*;

/// Read the head only. The test decides when the service reads any body.
async fn head(socket: &mut TcpStream, path: &str) {
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n\r\n") {
        assert!(bytes.len() < 16 * 1024);
        bytes.push(socket.read_u8().await.unwrap());
    }
    assert!(bytes.starts_with(format!("POST {path} HTTP/1.1\r\n").as_bytes()));
}

async fn warm(session: &Session, pooled: Option<TcpStream>) -> TcpStream {
    let answer = session.send(
        Request::post(format!("https://{HOST}/warm"))
            .body(body("ping"))
            .unwrap(),
    );
    let mut socket = match pooled {
        Some(socket) => socket,
        None => session.origin.accept().await.unwrap().0,
    };
    head(&mut socket, "/warm").await;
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

async fn first_part(socket: &mut TcpStream, answer: Answer) -> Body {
    // Keep the tail back until the app has consumed the first part.
    socket
        .write_all(b"HTTP/1.1 413 Content Too Large\r\nContent-Length: 8\r\n\r\npart")
        .await
        .unwrap();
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

async fn finish_reply(socket: &mut TcpStream, body: Body) {
    socket.write_all(b"tail").await.unwrap();
    assert!(body.collect().await.unwrap().to_bytes() == "tail");
}

async fn early(reuse: bool, reply: ReplyBody) {
    let mut session = Finish::Cancel.session().await;
    let pooled = if reuse {
        Some(warm(&session, None).await)
    } else {
        None
    };
    let mut wire = session.up.clone();
    let before = wire.borrow().bytes;
    let (data, mut made) = producer(&wire, before);
    let answer = session.send(upload_request(data));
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
            socket
                .write_all(b"HTTP/1.1 413 Content Too Large\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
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
            let body = first_part(&mut socket, answer).await;
            finish_reply(&mut socket, body).await;
        }
        ReplyBody::Drop => drop(first_part(&mut socket, answer).await),
    }

    // No wait for producer shutdown and no read or close on the old socket.
    // small() requires a new connection and checks the method's payload and path.
    session.small().await;
    cancelled(&mut made).await;
    let progress = *made.borrow();
    assert!(progress.upload_within_limit());
    check_prefix(&mut socket, progress.produced).await;
    session.close().await;
}

#[tokio::test]
async fn early_final_on_a_fresh_service_socket() {
    timeout(LIMIT, early(false, ReplyBody::Empty))
        .await
        .unwrap();
}

#[tokio::test]
async fn early_final_on_a_reused_service_socket() {
    timeout(LIMIT, early(true, ReplyBody::Empty)).await.unwrap();
}

#[tokio::test]
async fn an_early_final_body_reaches_the_app_in_full() {
    timeout(LIMIT, early(false, ReplyBody::Complete))
        .await
        .unwrap();
}

#[tokio::test]
async fn dropping_a_streaming_reply_stops_a_blocked_upload() {
    timeout(LIMIT, early(true, ReplyBody::Drop)).await.unwrap();
}

/// There is no blocked TCP write here. The driver is waiting for the app.
async fn waiting(cancel: bool) {
    let mut session = Finish::Cancel.session().await;
    let (resume, wait) = oneshot::channel();
    let data = futures_util::stream::once(async move {
        wait.await.map_err(io::Error::other)?;
        Ok::<_, io::Error>(Frame::data(Bytes::from_static(b"ping")))
    });
    let request = Request::post(format!("https://{HOST}/waiting"))
        .header(header::CONTENT_LENGTH, "4")
        .body(StreamBody::new(data).boxed())
        .unwrap();
    let answer = session.send(request);
    let mut socket = session.origin.accept().await.unwrap().0;
    head(&mut socket, "/waiting").await;
    let body = first_part(&mut socket, answer).await;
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
        finish_reply(&mut socket, body).await;
        drop(warm(&session, Some(socket)).await);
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
