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

async fn warm(session: &Session) -> TcpStream {
    let answer = session.send(
        Request::post(format!("https://{HOST}/warm"))
            .body(body("ping"))
            .unwrap(),
    );
    let mut socket = session.origin.accept().await.unwrap().0;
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

async fn early(reuse: bool) {
    let mut session = Finish::Cancel.session().await;
    let pooled = if reuse {
        Some(warm(&session).await)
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
    timeout(LIMIT, early(false)).await.unwrap();
}

#[tokio::test]
async fn early_final_on_a_reused_service_socket() {
    timeout(LIMIT, early(true)).await.unwrap();
}
