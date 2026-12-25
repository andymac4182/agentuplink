//! Warming a rotation candidate (`rotate-warm-candidate-v1`), with the real
//! relay and the real client on real sockets.

use super::*;

/// One way. A loopback dial is too quick to say how busy a session is.
const DELAY: Duration = Duration::from_millis(25);
const STREAMS: usize = 12;
const RECORD: usize = 32 * 1024;

/// Copy `from` to `to`, delivering everything [`DELAY`] later.
async fn delayed(
    mut from: tokio::net::tcp::OwnedReadHalf,
    mut to: tokio::net::tcp::OwnedWriteHalf,
) {
    let (queue, mut queued) = mpsc::channel::<(tokio::time::Instant, Vec<u8>)>(4 * 1024);
    let read = async move {
        let mut buffer = vec![0_u8; 64 * 1024];
        while let Ok(read @ 1..) = from.read(&mut buffer).await {
            let due = tokio::time::Instant::now() + DELAY;
            if queue.send((due, buffer[..read].to_vec())).await.is_err() {
                return;
            }
        }
    };
    let write = async move {
        while let Some((due, bytes)) = queued.recv().await {
            tokio::time::sleep_until(due).await;
            if to.write_all(&bytes).await.is_err() {
                return;
            }
        }
        let _ = to.shutdown().await;
    };
    tokio::join!(read, write);
}

async fn delayed_path(upstream: SocketAddr) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    tokio::spawn(async move {
        while let Ok((device, _)) = listener.accept().await {
            tokio::spawn(async move {
                let Ok(relay) = TcpStream::connect(upstream).await else {
                    return;
                };
                let (from_device, to_device) = device.into_split();
                let (from_relay, to_relay) = relay.into_split();
                tokio::spawn(delayed(from_device, to_relay));
                delayed(from_relay, to_device).await;
            });
        }
    });
    address
}

/// Both sides agree on the feature, busy streams go on while the candidate
/// is warmed, the handover commits, and the same streams use the new socket.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_busy_session_warms_its_candidate_and_then_commits() {
    let mut deployment = deploy_configured(&["localhost"], None, None, |options| {
        options.rotation.interval_seconds = 6;
        options.rotation.handshake_timeout_seconds = 4;
        options.rotation.overlap_seconds = 5;
    })
    .await;
    deployment.terminator = delayed_path(deployment.terminator).await;
    let client = deployment.client(key_proof());
    let mut handle = timeout(
        BUDGET,
        tunnel_exit_node::connect(ConnectOptions::new(client)),
    )
    .await
    .expect("connect in time")
    .expect("connect");
    timeout(BUDGET, handle.wait_ready())
        .await
        .expect("ready in time")
        .expect("ready");
    let first_generation = handle.status_snapshot().active_generation;

    let (stop, stopped) = tokio::sync::watch::channel(false);
    let mut streams = tokio::task::JoinSet::new();
    for index in 0..STREAMS {
        let mut stream = deployment.echo_stream().await;
        let stopped = stopped.clone();
        streams.spawn(async move {
            let mut records = 0_u32;
            while !*stopped.borrow() {
                let body: Vec<u8> = (0..RECORD)
                    .map(|at| (at + index + records as usize) as u8)
                    .collect();
                let echoed = stream_round_trip(&mut stream, &body).await;
                assert!(echoed == expected_echo(&body), "record {records}");
                records += 1;
            }
            records
        });
    }

    let rotated = async {
        while handle.status_snapshot().rotations_completed == 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        // Some records on the new socket too.
        tokio::time::sleep(Duration::from_millis(500)).await;
    };
    timeout(BUDGET, rotated).await.expect("a rotation in time");
    stop.send_replace(true);
    while let Some(records) = streams.join_next().await {
        assert!(records.expect("the stream goes on") > 0);
    }

    let status = handle.status_snapshot();
    assert!(status.active_generation > first_generation);
    assert_eq!(status.recoveries_completed, 0);
    let exit = status.candidate_warm;
    let relay = deployment
        .running
        .snapshot()
        .await
        .expect("snapshot")
        .warm_candidates;
    assert_eq!(relay.started, 1, "{relay:?}");
    assert_eq!(relay.both_done, 1, "{relay:?}");
    assert_eq!((exit.ramps_started, exit.ramps_finished), (1, 1));
    assert!(exit.bytes_sent > 0 && relay.filler_bytes_sent > 0);
    // Each side counted what the other sent, so none of it became a frame.
    assert_eq!(exit.bytes_sent, relay.filler_bytes_received);
    assert_eq!(exit.bytes_received, relay.filler_bytes_sent);

    // The relay also timed the freeze. It adds one once its event is written,
    // up to two seconds after COMPLETE.
    let timed = async {
        loop {
            let snapshot = deployment.running.snapshot().await.expect("snapshot");
            let freeze = snapshot.rotation_freeze_times;
            if freeze.fence.count > 0 {
                return freeze;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    let freeze = timeout(BUDGET, timed).await.expect("a timed freeze");
    let counts = [
        freeze.fence.count,
        freeze.drain.count,
        freeze.commit.count,
        freeze.first_reply.count,
    ];
    assert_eq!(counts, [1; 4], "{freeze:?}");
    // COMMIT and COMMITTED each cross the delayed path.
    assert!(
        freeze.commit.ms >= 2 * DELAY.as_millis() as u64,
        "{freeze:?}"
    );

    handle.shutdown().await.expect("client shutdown");
    deployment.running.shutdown().await.expect("relay shutdown");
}
