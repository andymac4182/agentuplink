//! One pool and a scripted peer kept alive across cancellation.
use super::*;
use tokio::io::AsyncReadExt;
use tokio::time::timeout;

#[cfg(feature = "transport")]
async fn verify_dial(
    dials: &mut tokio::sync::mpsc::Receiver<tokio::io::DuplexStream>,
) -> tokio::io::DuplexStream {
    use tokio::io::AsyncWriteExt;
    let mut peer = dials.recv().await.unwrap();
    wire::receive(&mut peer, wire::PING).await;
    peer.write_all(b"+PONG\r\n").await.unwrap();
    setup::answer_info(&mut peer, 41, "a").await;
    peer
}

#[tokio::test(start_paused = true)]
async fn retained_pool() {
    for op in [
        #[cfg(feature = "transport")]
        "BLPOP missing 0",
        "XREAD BLOCK 0 STREAMS missing 0",
    ] {
        timeout(Duration::from_secs(1), interrupt(op))
            .await
            .unwrap();
    }
}

async fn interrupt(op: &str) {
    const TICK: Duration = Duration::from_millis(20);
    #[cfg(feature = "transport")]
    let (pool, mut dials) = {
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        let factory = transport::Factory::new(
            setup::TestDial(tx),
            Default::default(),
            server::LoggedIn(server::Owner::disconnected(41)),
            Default::default(),
        );
        let config = transport::LeaseConfig {
            connections: 1,
            ..Default::default()
        };
        (
            transport::Leases::new(std::sync::Arc::new(factory), config),
            rx,
        )
    };
    #[cfg(feature = "transport")]
    let (mut lease, mut peer) = {
        let (lease, peer) = tokio::join!(pool.lease(end()), verify_dial(&mut dials));
        (lease.unwrap(), peer)
    };
    #[cfg(not(feature = "transport"))]
    let (pool, mut lease, mut peer) = {
        let (io, peer) = tokio::io::duplex(256);
        let pool = fixture::Pool::new(vec![fixture::Session::new(io)]).unwrap();
        let lease = pool.lease(end()).await.unwrap();
        (pool, lease, peer)
    };

    let words = args(op);
    let mut expected = Vec::new();
    wire::encode(&Array(words.iter().map(bulk).collect()), &mut expected);
    // Drop only the request future once its entire command has arrived.
    // The lease and a waiter on the same pool both outlive that operation.
    // Poll the borrower in a separate task. Its first Pending proves it
    // was waiting. Polling its JoinHandle cannot wake the borrower.
    let waiting = pool.clone();
    let (pending, observed) = tokio::sync::oneshot::channel();
    let mut next = tokio::spawn(async move {
        let mut lease = std::pin::pin!(waiting.lease(end()));
        let mut pending = Some(pending);
        std::future::poll_fn(|cx| {
            let result = lease.as_mut().poll(cx);
            if result.is_pending()
                && let Some(tx) = pending.take()
            {
                tx.send(()).unwrap();
            }
            result
        })
        .await
    });
    observed.await.unwrap();
    assert!(timeout(TICK, &mut next).await.is_err());
    #[cfg(feature = "transport")]
    let blocked = lease.run(request(&[words]), end());
    #[cfg(not(feature = "transport"))]
    let blocked = lease.execute(&words, end());
    tokio::select! {
        biased;
        _ = blocked => panic!("unexpected blocking reply"),
        () = wire::receive(&mut peer, &expected) => {}
    }

    #[cfg(feature = "transport")]
    {
        // A dirty Transport line stays with the lease until drop.
        assert!(timeout(TICK, peer.read_u8()).await.is_err());
        let err = lease
            .run(transport::Request::new("PING"), end())
            .await
            .unwrap_err();
        assert_eq!(err.sent(), transport::Sent::No);
        assert_eq!(err.kind(), &transport::Kind::Closed);
    }
    #[cfg(not(feature = "transport"))]
    {
        // Twin moves the socket into the cancelled future.
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
        assert_eq!((pool.capacity(), pool.available()), (1, 0));
        assert_eq!(
            lease.execute(&args("PING"), end()).await,
            Err(Error::NotDispatched)
        );
    }
    assert!(timeout(TICK, &mut next).await.is_err());
    drop(lease);
    let released = Instant::now();
    #[cfg(feature = "transport")]
    {
        use tokio::io::AsyncWriteExt;
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
        let (replacement, mut fresh) = tokio::join!(&mut next, verify_dial(&mut dials));
        let mut replacement = replacement.unwrap().unwrap();
        let (reply, ()) = tokio::join!(
            replacement.run(transport::Request::new("GET").arg("a"), end()),
            async {
                wire::receive(&mut fresh, wire::GET).await;
                fresh.write_all(b"$5\r\nfresh\r\n").await.unwrap();
            }
        );
        assert!(matches!(
            reply.unwrap().value(),
            transport::Value::Bulk(b"fresh")
        ));
        assert!(dials.try_recv().is_err());
    }
    #[cfg(not(feature = "transport"))]
    {
        assert!(matches!(next.await.unwrap(), Err(Error::NotDispatched)));
        assert_eq!((pool.capacity(), pool.available()), (0, 0));
        assert!(matches!(pool.lease(end()).await, Err(Error::NotDispatched)));
    }
    assert_eq!(released.elapsed(), Duration::ZERO);
}
