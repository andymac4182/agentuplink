use super::*;

type Pipe = tokio::io::DuplexStream;

const BOUNDS: Bounds = Bounds {
    calls: 128,
    window: 256 * 1024,
    largest: 64 * 1024,
    interval: Duration::from_secs(5),
    liveness: Duration::from_secs(15),
};

fn request() -> Request<()> {
    Request::post("/internal/v1/streams")
        .body(())
        .expect("request")
}

/// A connection whose calls are answered with what they sent.
fn echo(io: Pipe) -> tokio::task::JoinHandle<Result<(), PeerTransportError>> {
    let mut connection = Connection::accepted(io, BOUNDS);
    tokio::spawn(async move {
        while let Some(arrived) = connection.accept().await {
            let mut arrived = arrived?;
            tokio::spawn(async move {
                arrived.tx.answer(&Response::new(()))?;
                while let Some(part) = arrived.rx.receive().await? {
                    arrived.tx.send(part).await?;
                }
                arrived.tx.finish()
            });
        }
        Ok(())
    })
}

fn dial(io: Pipe) -> (Opener, tokio::task::JoinHandle<Option<PeerTransportError>>) {
    let (opener, mut connection) = Connection::dialled(io, BOUNDS);
    let task = tokio::spawn(async move { connection.accept().await.and_then(Result::err) });
    (opener, task)
}

async fn call(opener: &Opener, body: Bytes) -> Result<Bytes, PeerTransportError> {
    let (mut tx, mut rx) = opener.open(&request())?;
    let sending = body.clone();
    let send = async move {
        for part in sending.chunks(50_000) {
            tx.send(Bytes::copy_from_slice(part)).await?;
        }
        tx.finish()
    };
    let receive = async move {
        rx.answer().await?;
        let mut whole = BytesMut::new();
        while let Some(part) = rx.receive().await? {
            whole.put_slice(&part);
        }
        Ok(whole.freeze())
    };
    let (sent, received) = tokio::join!(send, receive);
    sent?;
    received
}

fn body(length: usize, seed: usize) -> Bytes {
    (0..length)
        .map(|place| (place * 31 + seed) as u8)
        .collect::<Vec<_>>()
        .into()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn calls_of_every_size_come_back_whole_side_by_side() {
    let (near, far) = tokio::io::duplex(10_000);
    let server = echo(far);
    let (opener, client) = dial(near);
    let mut calls = tokio::task::JoinSet::new();
    for turn in 0..100 {
        let opener = opener.clone();
        calls.spawn(async move {
            for size in [0, 1, 1_000, 5_000, 70_000, 700_000] {
                let sent = body(size + turn, turn);
                let received = call(&opener, sent.clone()).await.expect("answered");
                assert!(received == sent, "{size}");
            }
        });
    }
    while let Some(done) = calls.join_next().await {
        done.expect("call");
    }
    client.abort();
    let _ = client.await;
    server.await.expect("task").expect("ended in order");
}

/// Every place but one is taken by a call that nobody reads, and the last one
/// still does its work. What they hold is their windows, and no more.
#[tokio::test]
async fn calls_that_nobody_reads_hold_up_no_other() {
    let (near, far) = tokio::io::duplex(1 << 16);
    let _server = echo(far);
    let (opener, _client) = dial(near);
    let mut stuck = Vec::new();
    for turn in 0..127 {
        let (mut tx, rx) = opener.open(&request()).expect("opened");
        stuck.push(rx);
        // Its echo is never read, so this never ends.
        tokio::spawn(async move { while tx.send(body(60_000, turn)).await.is_ok() {} });
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let work = async {
        for turn in 0..16 {
            let sent = body(1_000, turn);
            assert!(call(&opener, sent.clone()).await.expect("answered") == sent);
        }
        let sent = body(4 << 20, 1);
        assert!(call(&opener, sent.clone()).await.expect("answered") == sent);
    };
    tokio::time::timeout(Duration::from_secs(20), work)
        .await
        .expect("in time");
    let mut held = 0;
    for rx in &stuck {
        while let Some(what) = rx.call.arrived.pop() {
            held += match what {
                In::Data(bytes) => bytes.len(),
                _ => 0,
            };
        }
    }
    assert!(held > 0 && held <= 127 * BOUNDS.window, "{held}");
    println!("127 unread calls held {held} bytes");
}

#[tokio::test]
async fn numbers_are_used_again_and_giving_up_frees_them() {
    let (near, far) = tokio::io::duplex(1 << 16);
    let _server = echo(far);
    let (opener, _client) = dial(near);
    // Far more than there are numbers, some given up at every stage.
    for turn in 0..5_000 {
        let (mut tx, mut rx) = opener.open(&request()).expect("a number is free");
        match turn % 4 {
            0 => drop((tx, rx)),
            1 => {
                let _ = tx.send(body(100, turn)).await;
                drop(tx);
                assert!(
                    async {
                        rx.answer().await?;
                        while rx.receive().await?.is_some() {}
                        Ok::<_, PeerTransportError>(())
                    }
                    .await
                    .is_err()
                );
            }
            2 => {
                tx.finish().expect("sent");
                rx.answer().await.expect("answered");
                drop(rx);
            }
            _ => assert_eq!(
                call(&opener, body(10, turn)).await.expect("echo"),
                body(10, turn)
            ),
        }
        tokio::task::yield_now().await;
    }
}

#[tokio::test]
async fn a_planned_end_finishes_what_is_open_and_refuses_the_rest() {
    let (near, far) = tokio::io::duplex(1 << 16);
    let mut connection = Connection::accepted(far, BOUNDS);
    let (opener, client) = dial(near);
    let (mut tx, mut rx) = opener.open(&request()).expect("opened");
    tx.send(body(10, 0)).await.expect("sent");
    let mut arrived = connection.accept().await.expect("one").expect("call");
    connection.leave();
    let server = tokio::spawn(async move { connection.accept().await.is_none() });
    while !opener.is_leaving() {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    assert!(matches!(
        opener.open(&request()),
        Err(PeerTransportError::GoAway)
    ));
    arrived.tx.answer(&Response::new(())).expect("answered");
    tx.finish().expect("finished");
    assert_eq!(arrived.rx.receive().await.expect("body"), Some(body(10, 0)));
    assert_eq!(arrived.rx.receive().await.expect("end"), None);
    arrived.tx.finish().expect("finished");
    rx.answer().await.expect("answer");
    assert_eq!(rx.receive().await.expect("end"), None);
    assert!(server.await.expect("task"));
    assert!(client.await.expect("task").is_none());
}

#[tokio::test]
async fn a_lost_connection_ends_every_call_with_an_error() {
    let (near, far) = tokio::io::duplex(1 << 16);
    let mut connection = Connection::accepted(far, BOUNDS);
    let (opener, _client) = dial(near);
    let (mut tx, mut rx) = opener.open(&request()).expect("opened");
    tx.send(body(10, 0)).await.expect("sent");
    let mut arrived = connection.accept().await.expect("one").expect("call");
    drop(connection);
    assert_eq!(
        arrived.rx.receive().await.expect("first"),
        Some(body(10, 0))
    );
    assert!(arrived.rx.receive().await.is_err());
    assert!(arrived.tx.answer(&Response::new(())).is_err());
    assert!(rx.answer().await.is_err());
    while tx.send(body(10, 0)).await.is_ok() {
        tokio::task::yield_now().await;
    }
    assert!(opener.open(&request()).is_err());
}

#[tokio::test(start_paused = true)]
async fn a_silent_peer_is_given_up_and_a_quiet_one_is_not() {
    let (near, far) = tokio::io::duplex(1 << 16);
    let _server = echo(far);
    let (_opener, quiet) = dial(near);
    let (near, _far) = tokio::io::duplex(1 << 16);
    let (_other, silent) = dial(near);
    let began = Instant::now();
    assert!(matches!(
        silent.await.expect("task"),
        Some(PeerTransportError::Timeout)
    ));
    assert_eq!(began.elapsed().as_secs(), 15);
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert!(!quiet.is_finished());
}

/// A frame as a peer could write it.
fn raw(kind: u8, id: u32, length: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = (u32::from(kind) << 24 | length).to_be_bytes().to_vec();
    out.extend(id.to_be_bytes());
    out.extend(payload);
    out
}

fn whole(kind: u8, id: u32, payload: &[u8]) -> Vec<u8> {
    raw(kind, id, payload.len() as u32, payload)
}

fn hello() -> Vec<u8> {
    let mut payload = vec![0, 1];
    payload.extend(128_u32.to_be_bytes());
    payload.extend((256_u32 * 1024).to_be_bytes());
    whole(kind::HELLO, 0, &payload)
}

fn open(id: u32) -> Vec<u8> {
    whole(
        kind::OPEN,
        id,
        &head::encode_request(&request()).expect("head"),
    )
}

/// What the accepting side says of these bytes.
async fn told(bytes: Vec<Vec<u8>>) -> Result<usize, PeerTransportError> {
    use tokio::io::AsyncWriteExt as _;
    let (mut near, far) = tokio::io::duplex(1 << 22);
    near.write_all(&bytes.concat()).await.expect("written");
    let mut connection = Connection::accepted(far, BOUNDS);
    let mut calls = Vec::new();
    loop {
        match tokio::time::timeout(Duration::from_millis(50), connection.accept()).await {
            Err(_) => return Ok(calls.len()),
            Ok(None) => return Ok(calls.len()),
            Ok(Some(Ok(call))) => calls.push(call),
            Ok(Some(Err(error))) => return Err(error),
        }
    }
}

#[tokio::test]
async fn a_peer_that_breaks_the_rules_loses_the_connection() {
    let too_much = whole(kind::DATA, 1, &[0; 64 * 1024]);
    let wrong = [
        ("no greeting", vec![open(1)]),
        ("two greetings", vec![hello(), hello()]),
        ("a call twice", vec![hello(), open(1), open(1)]),
        ("a number out of range", vec![hello(), open(256)]),
        (
            "an answer",
            vec![hello(), whole(kind::ANSWER, 1, &[0, 200, 0])],
        ),
        (
            "a large frame",
            vec![hello(), raw(kind::DATA, 1, 65_537, &[])],
        ),
        (
            "a large head",
            vec![hello(), raw(kind::OPEN, 1, 16_385, &[])],
        ),
        (
            "a head of nothing",
            vec![hello(), whole(kind::OPEN, 1, &[])],
        ),
        (
            "a short credit",
            vec![hello(), open(1), whole(kind::CREDIT, 1, &[1])],
        ),
        (
            "endless credit",
            vec![
                hello(),
                open(1),
                whole(kind::CREDIT, 1, &[255; 4]),
                whole(kind::CREDIT, 1, &[255; 4]),
            ],
        ),
        (
            "more than a call may send",
            [vec![hello(), open(1)], vec![too_much; 5]].concat(),
        ),
    ];
    for (case, bytes) in wrong {
        assert!(told(bytes).await.is_err(), "{case}");
    }
}

#[tokio::test]
async fn late_and_unknown_frames_are_skipped() {
    let fine = vec![
        hello(),
        open(1),
        // For a call that was never opened, or has ended.
        whole(kind::DATA | END, 7, b"late"),
        whole(kind::STOP, 7, &[0, 0, 0, 1]),
        // The next use of the same place ends the call before.
        open(1 | 1 << 24),
        whole(kind::DATA, 1, b"of the call before"),
        // A later version's.
        whole(0x3f, 5, b"something new"),
        whole(kind::PONG, 0, &[]),
        open(2),
    ];
    assert_eq!(told(fine).await.expect("no error"), 3);
}

#[tokio::test]
async fn a_peer_that_asks_and_never_reads_is_not_read_either() {
    use tokio::io::AsyncWriteExt as _;
    let (mut near, far) = tokio::io::duplex(4_096);
    let mut connection = Connection::accepted(far, BOUNDS);
    let serving = async {
        connection.accept().await;
    };
    let asking = async {
        near.write_all(&hello()).await.expect("written");
        let mut asked = 0_usize;
        while tokio::time::timeout(
            Duration::from_millis(100),
            near.write_all(&whole(kind::PING, 0, &[])),
        )
        .await
        .is_ok()
        {
            asked += 1;
        }
        asked
    };
    let asked = tokio::select! {
        () = serving => panic!("the connection ended"),
        asked = asking => asked,
    };
    assert!(asked < 20_000, "{asked}");
}

/// Changed bytes never panic, and never make a call out of nothing.
#[tokio::test]
async fn damaged_connections_end_or_go_on_but_never_panic() {
    let good = [
        hello(),
        open(1),
        whole(kind::DATA, 1, &[7; 300]),
        whole(kind::CREDIT, 1, &1_000_u32.to_be_bytes()),
        whole(kind::DATA | END, 1, b"end"),
        open(2),
        whole(kind::RESET, 2, &1_u32.to_be_bytes()),
        whole(kind::PING, 0, &[]),
    ]
    .concat();
    let mut state = 0x9e37_79b9_u32;
    for _ in 0..3_000 {
        let mut bytes = good.clone();
        for _ in 0..3 {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let place = state as usize % bytes.len();
            bytes[place] = (state >> 16) as u8;
        }
        let (mut near, far) = tokio::io::duplex(1 << 16);
        tokio::io::AsyncWriteExt::write_all(&mut near, &bytes)
            .await
            .expect("written");
        drop(near);
        let mut connection = Connection::accepted(far, BOUNDS);
        let mut calls = 0;
        while let Some(Ok(_)) = connection.accept().await {
            calls += 1;
        }
        assert!(calls <= 3);
    }
}
