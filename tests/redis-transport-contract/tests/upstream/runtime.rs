use super::wire::{GET, PING, receive};
use super::*;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex},
    time::timeout,
};

const TICK: Duration = Duration::from_millis(20);

pub(super) async fn ended(lane: &Lane) {
    timeout(Duration::from_secs(3), async {
        #[cfg(feature = "transport")]
        {
            lane.0.ended().await;
            assert!(lane.0.is_lost());
        }
        #[cfg(not(feature = "transport"))]
        {
            lane.closed().await;
            assert!(lane.is_closed());
        }
    })
    .await
    .expect("connection still open");
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn closed() {
    let server = Redis::start().await;
    let lane = server.lane().await;
    assert_eq!(run(&lane, "PING").await, Simple(b"PONG".to_vec()));
    server.close().unwrap();
    ended(&lane).await;
    for _ in 0..2 {
        assert_eq!(
            command(&lane.clone(), "SET k 1").await,
            Err(Error::NotDispatched)
        );
    }
    #[cfg(feature = "transport")]
    {
        let server = Redis::start().await;
        let lane = server.lane().await;
        let Int(id) = run(&lane, "CLIENT ID").await else {
            panic!("missing client id")
        };
        let other = server.lane().await;
        assert_eq!(run(&other, &format!("CLIENT KILL ID {id}")).await, Int(1));
        ended(&lane).await;
        assert_eq!(command(&lane, "GET k").await, Err(Error::NotDispatched));
        assert_eq!(run(&other, "PING").await, Simple(b"PONG".to_vec()));
        server.close().unwrap();
    }
}

async fn expect_eof(peer: &mut DuplexStream, within: Duration) {
    assert_eq!(
        timeout(within, peer.read(&mut [0]))
            .await
            .expect("driver kept socket open")
            .unwrap(),
        0
    );
}

#[tokio::test(start_paused = true)]
async fn dropped_handles() {
    let (io, mut peer) = duplex(128);
    let lane = open(io);
    let last = lane.clone();
    drop(lane);
    assert!(timeout(TICK, peer.read_u8()).await.is_err());
    let (answer, ()) = tokio::join!(command(&last, "PING"), async {
        receive(&mut peer, PING).await;
        peer.write_all(b"+PONG\r\n").await.unwrap();
    });
    assert_eq!(answer, Ok(Simple(b"PONG".to_vec())));
    assert!(timeout(TICK, peer.read_u8()).await.is_err());
    drop(last);
    // The idle driver owes no reply and has no active watchdog.
    expect_eof(&mut peer, TICK).await;
}

// Independent observation from the only other connection to this child.
// CLIENT LIST is fixture traffic because Twin deliberately restricts CLIENT.
async fn clients(control: &mut tokio::net::TcpStream) -> (usize, usize) {
    use tokio::io::{AsyncBufReadExt, BufReader};
    control
        .write_all(b"*2\r\n$6\r\nCLIENT\r\n$4\r\nLIST\r\n")
        .await
        .unwrap();
    let mut input = BufReader::new(control);
    let mut header = String::new();
    // The largest accepted header is "$16383\r\n".
    (&mut input).take(8).read_line(&mut header).await.unwrap();
    let length: usize = header
        .strip_prefix('$')
        .unwrap()
        .strip_suffix("\r\n")
        .unwrap()
        .parse()
        .unwrap();
    assert!(length < 16 * 1024);
    let mut list = vec![0; length + 2];
    input.read_exact(&mut list).await.unwrap();
    assert_eq!(&list[length..], b"\r\n");
    let mut count = 0;
    let mut blocked = 0;
    for row in list[..length]
        .split(|b| *b == b'\n')
        .filter(|r| !r.is_empty())
    {
        assert!(row.starts_with(b"id="));
        let flags = row
            .split(|b| *b == b' ')
            .find_map(|field| field.strip_prefix(b"flags="))
            .unwrap();
        count += 1;
        blocked += usize::from(flags.contains(&b'b'));
    }
    (count, blocked)
}

async fn observe(control: &mut tokio::net::TcpStream, connected: usize, blocked: usize) {
    timeout(Duration::from_millis(500), async {
        while clients(control).await != (connected, blocked) {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .expect("Redis did not observe expected connection state");
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn real_dropped_handles() {
    let server = Redis::start().await;
    let mut control = server.stream().await;
    let lane = server.lane().await;
    let last = lane.clone();
    drop(lane);
    assert_eq!(run(&last, "PING").await, Simple(b"PONG".to_vec()));
    observe(&mut control, 2, 0).await;
    drop(last);
    observe(&mut control, 1, 0).await;
    server.close().unwrap();
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn drop_blocked_lease() {
    let server = Redis::start().await;
    let mut control = server.stream().await;
    for op in [
        #[cfg(feature = "transport")]
        "BLPOP missing 0",
        "XREAD BLOCK 0 STREAMS missing 0",
    ] {
        let mut lease = transaction::Exclusive::new(&server).await;
        let pool = lease.pool.clone();
        #[cfg(not(feature = "transport"))]
        assert_eq!(
            lease.send("BLPOP missing 0").await,
            Err(Error::NotDispatched)
        );
        observe(&mut control, 2, 0).await;
        let start = Instant::now();
        // The operation owns the exclusive lease. Wait until Redis actually
        // reports it blocked, then drop the whole future without an answer.
        tokio::select! {
            biased;
            _ = async move { lease.send(op).await } => panic!("blocking read finished early"),
            () = observe(&mut control, 2, 1) => {}
        }
        observe(&mut control, 1, 0).await;
        assert!(start.elapsed() < Duration::from_secs(2));
        transaction::after_discard(&pool).await;
        drop(pool);
        observe(&mut control, 1, 0).await;
    }
    server.close().unwrap();
}

async fn abandon(lane: Lane, peer: &mut DuplexStream) {
    let query = tokio::spawn(async move { command(&lane, "GET a").await });
    receive(peer, GET).await;
    query.abort();
    assert!(query.await.unwrap_err().is_cancelled());
}

#[tokio::test(start_paused = true)]
async fn drop_during_drain() {
    let (io, mut peer) = duplex(128);
    let start = Instant::now();
    abandon(open(io), &mut peer).await;
    // The cancelled task owned the last handle. Drain the outstanding GET
    // before closing, even if only the trailing LF is missing.
    assert!(timeout(TICK, peer.read_u8()).await.is_err());
    peer.write_all(b"$4\r\nlate\r").await.unwrap();
    assert!(timeout(TICK, peer.read_u8()).await.is_err());
    peer.write_all(b"\n").await.unwrap();
    expect_eof(&mut peer, TICK).await;
    assert!(start.elapsed() < Duration::from_millis(100));
}

#[tokio::test(start_paused = true)]
async fn abandoned_watchdog() {
    let (io, mut peer) = duplex(128);
    let lane = open(io);
    let start = Instant::now();
    abandon(lane.clone(), &mut peer).await;
    // Keep the last handle. With no reply the 2s watchdog alone retires it.
    assert!(
        timeout(Duration::from_millis(1990), peer.read_u8())
            .await
            .is_err()
    );
    expect_eof(&mut peer, TICK).await;
    assert!(start.elapsed() >= Duration::from_secs(2));
    assert_eq!(command(&lane, "PING").await, Err(Error::NotDispatched));
}

#[tokio::test(start_paused = true)]
async fn final_handle_watchdog() {
    for partial in [false, true] {
        let (io, mut peer) = duplex(4);
        let start = Instant::now();
        abandon(open(io), &mut peer).await;
        if partial {
            tokio::time::sleep(Duration::from_millis(500)).await;
            // More than the duplex capacity, so the driver must read.
            timeout(TICK, peer.write_all(b"$5\r\nlater\r"))
                .await
                .unwrap()
                .unwrap();
        }
        // No additional handle, reply completion or peer EOF. Partial input
        // must not restart the watchdog measured from the initial dispatch.
        let before = start + Duration::from_millis(1990);
        assert!(
            tokio::time::timeout_at(before, peer.read_u8())
                .await
                .is_err()
        );
        expect_eof(&mut peer, TICK).await;
        assert!((Duration::from_secs(2)..=Duration::from_millis(2010)).contains(&start.elapsed()));
    }
}

#[tokio::test(start_paused = true)]
async fn cancelled_rejection() {
    let (io, mut peer) = duplex(128);
    let lane = open(io);
    for response in [
        b"-WRONGTYPE synthetic\r\n".as_slice(),
        b"-TRYAGAIN busy\r\n",
    ] {
        abandon(lane.clone(), &mut peer).await;
        peer.write_all(response).await.unwrap();
        // No repeat GET even beyond the reference's 64ms retry interval.
        assert!(
            timeout(Duration::from_millis(100), peer.read_u8())
                .await
                .is_err()
        );
        let (answer, ()) = tokio::join!(command(&lane, "PING"), async {
            receive(&mut peer, PING).await;
            peer.write_all(b"+PONG\r\n").await.unwrap();
        });
        assert_eq!(answer, Ok(Simple(b"PONG".to_vec())));
        assert!(timeout(TICK, peer.read_u8()).await.is_err());
    }
}

#[tokio::test(start_paused = true)]
async fn split_timeout() {
    let (io, mut peer) = duplex(256);
    let lane = open(io);
    let request = args("GET a");
    for partial in [b"".as_slice(), b"$4\r\nl", b"$4\r\nlate\r"] {
        let (answer, ()) =
            tokio::join!(lane.query_before(&request, Instant::now() + TICK), async {
                receive(&mut peer, GET).await;
                peer.write_all(partial).await.unwrap();
            });
        assert_eq!(answer, Err(Error::OutcomeUnknown));
        peer.write_all(&b"$4\r\nlate\r\n"[partial.len()..])
            .await
            .unwrap();
        let (next, ()) = tokio::join!(command(&lane, "GET b"), async {
            receive(&mut peer, b"*2\r\n$3\r\nGET\r\n$1\r\nb\r\n").await;
            peer.write_all(b"$5\r\nearly\r\n").await.unwrap();
        });
        assert_eq!(next, Ok(bulk("early")));
    }
}

#[tokio::test(start_paused = true)]
async fn cut_write() {
    // Make the socket smaller than the very first request, and withhold
    // reads until the watchdog expires. Nothing may follow that prefix.
    let (io, mut peer) = duplex(11);
    let lane = open(io);
    let result = lane
        .query_before(&args("SET big a-long-value"), Instant::now() + TICK)
        .await;
    assert_eq!(result, Err(Error::OutcomeUnknown));
    ended(&lane).await;
    assert_eq!(
        command(&lane, "SET other value").await,
        Err(Error::NotDispatched)
    );
    let mut seen = vec![];
    peer.read_to_end(&mut seen).await.unwrap();
    assert_eq!(seen, &b"*3\r\n$3\r\nSET\r\n"[..11]);
}

#[tokio::test(start_paused = true)]
async fn unsupported_modes() {
    let (io, mut peer) = duplex(256);
    let lane = open(io);
    for cmd in [
        "SUBSCRIBE news",
        "PSUBSCRIBE new*",
        "SSUBSCRIBE news",
        "UNSUBSCRIBE",
        "PUNSUBSCRIBE",
        "SUNSUBSCRIBE",
        "MONITOR",
        "HELLO 3",
        "CLIENT TRACKING ON",
        "CLIENT CACHING YES",
        "CLIENT REPLY OFF",
        "WATCH item",
        "MULTI",
        "EXEC",
        "DISCARD",
        "BLPOP k 0",
        "XREAD BLOCK 0 STREAMS a 0",
        "XREADGROUP GROUP STREAMS c BLOCK 0 STREAMS s >",
        "XREADGROUP GROUP g streams COUNT 1 BLOCK 0 STREAMS s >",
    ] {
        assert_eq!(
            command(&lane, cmd).await,
            Err(Error::NotDispatched),
            "{cmd}"
        );
        assert_eq!(
            pipeline(&lane, &[args("SET k v"), args(cmd)]).await,
            Err(Error::NotDispatched)
        );
    }
    // Neither the blocking command nor a pipeline prefix may reach the peer.
    assert!(timeout(TICK, peer.read_u8()).await.is_err());
    let read = "XREADGROUP GROUP g BLOCK STREAMS s >";
    #[cfg(feature = "transport")]
    {
        let mut expected = PING.to_vec();
        wire::encode(&Array(args(read).iter().map(bulk).collect()), &mut expected);
        let requests = ["PING", read];
        let (answers, ()) = tokio::join!(group(&lane, &requests), async {
            receive(&mut peer, &expected).await;
            peer.write_all(b"+PONG\r\n*-1\r\n").await.unwrap();
        });
        assert_eq!(answers, [Simple(b"PONG".to_vec()), NullArray]);
    }
    #[cfg(not(feature = "transport"))]
    assert_eq!(command(&lane, read).await, Err(Error::NotDispatched));
    let (answer, ()) = tokio::join!(command(&lane, "PING"), async {
        receive(&mut peer, PING).await;
        peer.write_all(b"+PONG\r\n").await.unwrap();
    });
    assert_eq!(answer, Ok(Simple(b"PONG".to_vec())));
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn empty() {
    let server = Redis::start().await;
    let lane = server.lane().await;
    #[cfg(not(feature = "transport"))]
    {
        assert_eq!(
            lane.query_before(&[], end()).await,
            Err(Error::NotDispatched)
        );
        assert_eq!(pipeline(&lane, &[]).await, Err(Error::NotDispatched));
        assert_eq!(
            pipeline(&lane, &[args("SET k v"), vec![]]).await,
            Err(Error::NotDispatched)
        );
        assert_eq!(raw(&lane, &[b""]).await, Err(Error::NotDispatched));
        assert_eq!(run(&lane, "EXISTS k").await, Int(0));
    }
    // A transport Request must contain at least one field. A zero-length
    // verb is still one field, so Redis itself reports the unknown command.
    #[cfg(feature = "transport")]
    assert_eq!(raw(&lane, &[b""]).await, Err(Error::Server("ERR".into())));
    assert_eq!(run(&lane, "PING").await, Simple(b"PONG".to_vec()));
    server.close().unwrap();
}

#[tokio::test(start_paused = true)]
async fn byte_status() {
    let (io, mut peer) = duplex(128);
    let lane = open(io);
    let (response, ()) = tokio::join!(group(&lane, &["PING", "PING"]), async {
        receive(&mut peer, &PING.repeat(2)).await;
        peer.write_all(b"*2\r\n$2\r\nok\r\n+a\xc3\r\n+PONG\r\n")
            .await
            .unwrap();
    });
    assert_eq!(
        response,
        [
            Array(vec![bulk("ok"), Simple(vec![b'a', 0xc3])]),
            Simple(b"PONG".to_vec())
        ]
    );
}

fn bounded(io: DuplexStream, batches: usize, commands: usize) -> Lane {
    bounded_bytes(io, batches, commands, 16 * 1024)
}

fn bounded_bytes(io: DuplexStream, batches: usize, commands: usize, batch_bytes: usize) -> Lane {
    #[cfg(feature = "transport")]
    return Lane(transport::share_verified(
        io,
        transport::SharedConfig {
            batches,
            far_batches: batches,
            batch_bytes,
            batch_commands: commands,
            queue_commands: commands.max(3),
            ..Default::default()
        },
    ));
    #[cfg(not(feature = "transport"))]
    fixture::Session::with_config(
        io,
        fixture::Config {
            max_batches: batches,
            batch_bytes,
            batch_commands: commands,
            queue: commands.max(3),
            ..Default::default()
        },
    )
    .unwrap()
    .into_lane()
    .unwrap()
}

#[tokio::test(start_paused = true)]
async fn batch_byte_boundary() {
    // Only one batch can be in flight. Hold it with a PING so the next two
    // independent, already polled callers compete for the same byte budget.
    const LIMIT: usize = 40;
    for (last, extra) in [("GET b", 0), ("GET bb", 1)] {
        let mut second = Vec::new();
        wire::encode(&Array(args(last).iter().map(bulk).collect()), &mut second);
        assert_eq!(GET.len() + second.len(), LIMIT + extra);
        let (io, mut peer) = duplex(128);
        let lane = bounded_bytes(io, 1, 4, LIMIT);
        let gate = lane.clone();
        let first = tokio::spawn(async move { command(&gate, "PING").await });
        receive(&mut peer, PING).await;
        let mut a = std::pin::pin!(command(&lane, "GET a"));
        let mut b = std::pin::pin!(command(&lane, last));
        assert!(timeout(TICK, &mut a).await.is_err());
        assert!(timeout(TICK, &mut b).await.is_err());
        assert!(timeout(TICK, peer.read_u8()).await.is_err());
        peer.write_all(b"+PONG\r\n").await.unwrap();
        assert_eq!(first.await.unwrap(), Ok(Simple(b"PONG".to_vec())));
        receive(&mut peer, GET).await;
        if extra == 0 {
            timeout(TICK, receive(&mut peer, &second)).await.unwrap();
        } else {
            assert!(timeout(TICK, peer.read_u8()).await.is_err());
        }
        peer.write_all(b"$1\r\nA\r\n").await.unwrap();
        assert_eq!(a.await, Ok(bulk("A")));
        if extra != 0 {
            timeout(TICK, receive(&mut peer, &second)).await.unwrap();
        }
        peer.write_all(b"$1\r\nB\r\n").await.unwrap();
        assert_eq!(b.await, Ok(bulk("B")));
        assert!(timeout(TICK, peer.read_u8()).await.is_err());
    }
}

#[tokio::test(start_paused = true)]
async fn batch_bound() {
    let (io, mut peer) = duplex(256);
    let lane = bounded(io, 2, 1);
    let issue = || {
        let handle = lane.clone();
        tokio::spawn(async move { run(&handle, "PING").await })
    };
    let first = issue();
    receive(&mut peer, PING).await;
    let second = issue();
    receive(&mut peer, PING).await;
    let third = issue();
    assert!(timeout(TICK, peer.read_u8()).await.is_err());
    peer.write_all(b":1\r\n").await.unwrap();
    assert_eq!(first.await.unwrap(), Int(1));
    receive(&mut peer, PING).await;
    peer.write_all(b":2\r\n:3\r\n").await.unwrap();
    assert_eq!(second.await.unwrap(), Int(2));
    assert_eq!(third.await.unwrap(), Int(3));
}

#[tokio::test(start_paused = true)]
async fn group_bound() {
    let (io, mut peer) = duplex(256);
    let lane = bounded(io, 1, 3);
    let handle = lane.clone();
    let first = tokio::spawn(async move { group(&handle, &["PING", "PING", "PING"]).await });
    receive(&mut peer, &PING.repeat(3)).await;
    let handle = lane.clone();
    let cancel = tokio::spawn(async move { command(&handle, "GET a").await });
    assert!(timeout(TICK, peer.read_u8()).await.is_err());
    cancel.abort();
    assert!(cancel.await.unwrap_err().is_cancelled());
    let handle = lane.clone();
    let next = tokio::spawn(async move { command(&handle, "PING").await });
    peer.write_all(b":1\r\n:2\r\n").await.unwrap();
    assert!(timeout(TICK, peer.read_u8()).await.is_err());
    peer.write_all(b":3\r\n").await.unwrap();
    assert_eq!(first.await.unwrap(), [Int(1), Int(2), Int(3)]);
    receive(&mut peer, PING).await;
    peer.write_all(b":4\r\n").await.unwrap();
    assert_eq!(next.await.unwrap(), Ok(Int(4)));
}

#[tokio::test(start_paused = true)]
async fn oversized_group() {
    let (io, mut peer) = duplex(256);
    let lane = bounded(io, 1, 3);
    let request = vec![args("PING"); 5];
    assert_eq!(pipeline(&lane, &request).await, Err(Error::NotDispatched));
    assert!(timeout(TICK, peer.read_u8()).await.is_err());
}

#[tokio::test(start_paused = true)]
async fn unanswered() {
    let (io, mut peer) = duplex(128);
    let lane = bounded(io, 2, 1);
    for _ in 0..2 {
        let deadline = Instant::now() + TICK;
        assert_eq!(
            lane.query_before(&args("PING"), deadline).await,
            Err(Error::OutcomeUnknown)
        );
        receive(&mut peer, PING).await;
    }
    // The slots still need real replies. A third call expires unsent.
    assert_eq!(
        lane.query_before(&args("GET a"), Instant::now() + TICK)
            .await,
        Err(Error::NotDispatched)
    );
    peer.write_all(b":1\r\n:2\r\n").await.unwrap();
    let (answer, ()) = tokio::join!(command(&lane, "PING"), async {
        receive(&mut peer, PING).await;
        peer.write_all(b":3\r\n").await.unwrap();
    });
    assert_eq!(answer, Ok(Int(3)));
}

#[tokio::test(start_paused = true)]
async fn big_duplex() {
    let (io, mut peer) = duplex(256);
    let lane = open(io);
    let mut tasks = tokio::task::JoinSet::new();
    for tag in [1, 2, 3] {
        let lane = lane.clone();
        tasks.spawn(async move {
            let payload = vec![tag; 4096];
            assert_eq!(raw(&lane, &[b"ECHO", &payload]).await, Ok(bulk(&payload)));
        });
    }
    timeout(Duration::from_secs(5), async {
        for _ in 0..3 {
            receive(&mut peer, b"*2\r\n$4\r\nECHO\r\n$4096\r\n").await;
            let mut payload = vec![0; 4096];
            peer.read_exact(&mut payload).await.unwrap();
            receive(&mut peer, b"\r\n").await;
            peer.write_all(b"$4096\r\n").await.unwrap();
            peer.write_all(&payload).await.unwrap();
            peer.write_all(b"\r\n").await.unwrap();
        }
        assert_eq!(tasks.join_all().await.len(), 3);
    })
    .await
    .expect("both directions blocked");
}

fn configured(
    stream: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    batches: usize,
) -> Result<Lane, Error> {
    #[cfg(feature = "transport")]
    {
        let default = transport::SharedConfig::default();
        assert_eq!(
            (
                default.queue_commands,
                default.batch_commands,
                default.batch_bytes,
                default.batches
            ),
            (1024, 64, 16384, 2)
        );
        let custom = transport::SharedConfig {
            queue_commands: 100,
            batch_bytes: 16 * 1024 * 1024,
            batches,
            ..default
        };
        assert_eq!(
            (custom.queue_commands, custom.batches, custom.batch_bytes),
            (100, batches, 16 * 1024 * 1024)
        );
        Ok(Lane(transport::share_verified(stream, custom)))
    }
    #[cfg(not(feature = "transport"))]
    {
        let default = fixture::Config::default();
        assert_eq!(
            (
                default.queue,
                default.batch_commands,
                default.batch_bytes,
                default.max_batches
            ),
            (1024, 64, 16384, 8)
        );
        let custom = fixture::Config {
            queue: 100,
            batch_bytes: 16 * 1024 * 1024,
            max_batches: batches,
            ..default
        };
        assert_eq!(
            (custom.queue, custom.max_batches, custom.batch_bytes),
            (100, batches, 16 * 1024 * 1024)
        );
        fixture::Session::with_config(stream, custom)?.into_lane()
    }
}

#[tokio::test(start_paused = true)]
async fn configured_batches() {
    fn shared<T: Send + Sync>() {}
    shared::<Lane>();
    // The upstream setting is a permit count. Our counts refer to batches.
    // Check acceptance and dispatch, not 128 simultaneous operations.
    for batches in [0, 4, 16, 17, 128] {
        let (io, mut peer) = duplex(128);
        let configured = configured(io, batches);
        #[cfg(not(feature = "transport"))]
        if !(1..=16).contains(&batches) {
            assert!(matches!(configured, Err(Error::NotDispatched)));
            assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
            continue;
        }
        let lane = configured.unwrap();
        let (result, ()) = timeout(TICK, async {
            tokio::join!(command(&lane, "GET a"), async {
                receive(&mut peer, GET).await;
                peer.write_all(b"$1\r\nx\r\n").await.unwrap();
            })
        })
        .await
        .unwrap();
        assert_eq!(result, Ok(bulk("x")));
    }
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn settings() {
    let server = Redis::start().await;
    let lane = configured(server.stream().await, 4).unwrap();
    check(&lane, &[("SET k value", ok()), ("GET k", bulk("value"))]).await;
    #[cfg(feature = "transport")]
    {
        // Zero on transport normalizes count limits to one.
        let other = Lane(transport::share_verified(
            server.stream().await,
            transport::SharedConfig {
                batches: 0,
                queue_commands: 0,
                batch_commands: 0,
                ..Default::default()
            },
        ));
        assert_eq!(
            pipeline(&other, &[args("GET k"), args("PING")]).await,
            Err(Error::NotDispatched)
        );
        assert_eq!(run(&other, "GET k").await, bulk("value"));
    }
    #[cfg(not(feature = "transport"))]
    for invalid in [
        fixture::Config {
            queue: 0,
            ..Default::default()
        },
        fixture::Config {
            batch_commands: 0,
            ..Default::default()
        },
        fixture::Config {
            max_batches: 0,
            ..Default::default()
        },
    ] {
        assert!(matches!(
            fixture::Session::with_config(server.stream().await, invalid),
            Err(Error::NotDispatched)
        ));
    }
    server.close().unwrap();
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn uncached() {
    let server = Redis::start().await;
    let reader = server.lane().await;
    let writer = server.lane().await;
    assert_eq!(
        group(
            &writer,
            &[
                "HSET h a 1 b 2 ab 3",
                "SET word 0123456789abcdefghijklmnopqrstuvwxyz",
                "SET first 1",
                "SET second 2",
                "SET third 3"
            ]
        )
        .await,
        [Int(3), ok(), ok(), ok(), ok()]
    );
    for _ in 0..2 {
        check(
            &reader,
            &[
                ("HGET h a", bulk("1")),
                ("HGET h missing", Bulk(None)),
                ("HGETALL h", list(&["a", "1", "b", "2", "ab", "3"])),
                ("HMGET h a b", list(&["1", "2"])),
                ("HMGET h ab", list(&["3"])),
                ("GET first", bulk("1")),
                ("MGET first second third", list(&["1", "2", "3"])),
            ],
        )
        .await;
        #[cfg(feature = "transport")]
        check(
            &reader,
            &[
                ("GETRANGE word 1 23", bulk("123456789abcdefghijklmn")),
                ("GETRANGE word 12 3", bulk("")),
                ("KEYS fir*", list(&["first"])),
                ("BITCOUNT first", Int(3)),
            ],
        )
        .await;
    }
    check(
        &writer,
        &[("SET first bar", ok()), ("HSET h ab 44", Int(0))],
    )
    .await;
    assert_eq!(run(&reader, "HMGET h ab").await, list(&["44"]));
    assert_eq!(run(&reader, "GET first").await, bulk("bar"));
    #[cfg(feature = "transport")]
    check(
        &reader,
        &[("BITCOUNT first", Int(10)), ("BITCOUNT first", Int(10))],
    )
    .await;
    assert_eq!(run(&writer, "DEL first second").await, Int(2));
    check(
        &reader,
        &[
            ("GET first", Bulk(None)),
            ("GET second", Bulk(None)),
            ("GET third", bulk("3")),
            (
                "MGET first second third",
                Array(vec![Bulk(None), Bulk(None), bulk("3")]),
            ),
        ],
    )
    .await;
    #[cfg(feature = "transport")]
    for flush in ["FLUSHDB", "FLUSHALL"] {
        assert_eq!(run(&writer, "MSET one 1 two 2").await, ok());
        for _ in 0..2 {
            assert_eq!(run(&reader, "MGET one two").await, list(&["1", "2"]));
        }
        assert_eq!(run(&writer, flush).await, ok());
        assert_eq!(
            run(&reader, "MGET one two").await,
            Array(vec![Bulk(None), Bulk(None)])
        );
    }
    server.close().unwrap();
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn simple_commands() {
    let server = Redis::start().await;
    let lane = server.lane().await;
    check(
        &lane,
        &[
            ("SET greet green", ok()),
            ("GET greet", bulk("green")),
            ("SET counter 0", ok()),
            ("INCR counter", Int(1)),
            ("INCRBY counter 3", Int(4)),
            ("SET temp item", ok()),
            ("DEL temp", Int(1)),
        ],
    )
    .await;
    #[cfg(feature = "transport")]
    {
        check(
            &lane,
            &[
                ("TYPE greet", Simple(b"string".to_vec())),
                ("LPUSH letters a", Int(1)),
                ("LPUSH letters b", Int(2)),
                ("LPUSH letters c", Int(3)),
                ("LRANGE letters 0 -1", list(&["c", "b", "a"])),
            ],
        )
        .await;
        let limits = array(run(&lane, "CONFIG GET *-max-*-entries").await);
        assert!(limits.len().is_multiple_of(2));
        assert!(
            limits
                .as_chunks::<2>()
                .0
                .iter()
                .any(|[k, v]| *k == bulk("set-max-intset-entries") && matches!(v, Bulk(Some(_))))
        );
    }
    server.close().unwrap();
}

// Pin the reason for excluding entire command families. If the fixture ever
// gains a verb in this list, re-evaluate the corresponding upstream cases.
#[cfg(not(feature = "transport"))]
#[tokio::test(start_paused = true)]
async fn excluded_verbs() {
    let (io, mut peer) = duplex(256);
    let lane = open(io);
    for family in [
        "HKEYS HSCAN HMSET HINCRBY HINCRBYFLOAT",
        "CONFIG OBJECT SETEX INCREX",
        "GEOADD GEODIST GEOHASH GEOPOS GEORADIUS GEORADIUSBYMEMBER",
        "VADD VCARD VDIM VEMB VGETATTR VINFO VLINKS VRANDMEMBER VREM VSETATTR VSIM",
        "HOTKEYS CLUSTER ROLE PUBLISH SPUBLISH PUBSUB",
        "XACK XACKDEL XAUTOCLAIM XCFGSET XCLAIM XDEL XDELEX XGROUP XINFO XNACK XPENDING XREADGROUP XREVRANGE XTRIM",
        "BF.ADD BF.CARD BF.EXISTS BF.INFO BF.INSERT BF.MADD BF.MEXISTS BF.RESERVE BF.SCANDUMP BF.LOADCHUNK",
        "JSON.ARRAPPEND JSON.ARRINDEX JSON.ARRINSERT JSON.ARRLEN JSON.ARRPOP JSON.ARRTRIM JSON.CLEAR JSON.DEBUG JSON.DEL JSON.FORGET JSON.GET JSON.MERGE JSON.MGET JSON.MSET JSON.NUMINCRBY JSON.NUMMULTBY JSON.OBJKEYS JSON.OBJLEN JSON.RESP JSON.SET JSON.STRAPPEND JSON.STRLEN JSON.TOGGLE JSON.TYPE",
        "FT.CREATE FT.SEARCH FT.INFO FT.DROPINDEX",
    ] {
        for verb in family.split_ascii_whitespace() {
            let call = args(&format!("{verb} x"));
            assert_eq!(
                lane.query_before(&call, end()).await,
                Err(Error::NotDispatched),
                "{verb}"
            );
            assert_eq!(
                pipeline(&lane, &[args("SET x y"), call]).await,
                Err(Error::NotDispatched),
                "{verb}"
            );
        }
    }
    let (reply, ()) = tokio::join!(command(&lane, "PING"), async {
        receive(&mut peer, PING).await;
        peer.write_all(b"+PONG\r\n").await.unwrap();
    });
    assert_eq!(reply, Ok(Simple(b"PONG".to_vec())));
}
