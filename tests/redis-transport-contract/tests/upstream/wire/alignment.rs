//! Check frame boundaries in the presence of errors and end-of-stream.
use super::*;

#[tokio::test(start_paused = true)]
async fn empty_array_depth() {
    let max = if cfg!(feature = "transport") { 16 } else { 24 };
    // The empty leaf is itself an array, unlike the integer leaf in
    // aggregate_boundaries. It consumes one level even with no children.
    for parents in [max - 2, max - 1, max] {
        let mut wire = b"*1\r\n".repeat(parents);
        wire.extend(b"*0\r\n");
        if parents < max {
            let value = (0..parents).fold(Array(vec![]), |v, _| Array(vec![v]));
            valid(&wire, value).await;
        } else {
            invalid(&wire).await;
            let (lane, mut peer) = boundary::pair(256);
            assert_eq!(
                peer.ping(&lane, &wire, &[wire.len() - 1, 1]).await,
                Err(Error::OutcomeUnknown)
            );
            assert_eq!(command(&lane, "PING").await, Err(Error::NotDispatched));
        }
    }
}

async fn loading_then_ok(eof: bool) {
    let (io, mut peer) = duplex(256);
    let lane = open(io);
    let first = b"*3\r\n+OK\r\n-LOADING synthetic warmup\r\n+OK\r\n";
    let expected = Array(vec![ok(), rejected("LOADING"), ok()]);
    #[cfg(not(feature = "transport"))]
    exact_consumption(first, &expected);

    #[cfg(feature = "transport")]
    let answers = async {
        let request = transport::Request::new("PING").and("PING");
        let reply = lane.0.run(request, end()).await.unwrap();
        let transport::Value::Array(mut items) = reply.value() else {
            panic!("expected an array")
        };
        let Some(transport::Value::Error(error)) = items.nth(1) else {
            panic!("expected a nested error")
        };
        assert_eq!(error.code(), Some("LOADING"));
        assert_eq!(error.text(), b"LOADING synthetic warmup");
        reply.values().map(adapter::owned).collect::<Vec<_>>()
    };
    #[cfg(not(feature = "transport"))]
    let answers = group(&lane, &["PING", "PING"]);

    let (got, ()) = tokio::join!(answers, async {
        receive(&mut peer, &PING.repeat(2)).await;
        peer.write_all(&[first.as_slice(), b"+OK\r\n"].concat())
            .await
            .unwrap();
        if eof {
            peer.shutdown().await.unwrap();
        }
    });
    assert_eq!(got, [expected, ok()]);
    if eof {
        runtime::ended(&lane).await;
        assert_eq!(command(&lane, "PING").await, Err(Error::NotDispatched));
    } else {
        assert_eq!(frame(&lane, &mut peer, b":7\r\n", &[1]).await, Ok(Int(7)));
    }
}

#[tokio::test(start_paused = true)]
async fn nested_loading_at_eof() {
    loading_then_ok(true).await;
}

#[tokio::test(start_paused = true)]
async fn nested_loading() {
    loading_then_ok(false).await;
}

#[tokio::test(start_paused = true)]
async fn malformed_after_dispatch() {
    for bad in [
        b"*2\r\n+OK\r\n:nope\r\n".as_slice(),
        b"#t\r\n",
        b"$1\r\nx\r!",
    ] {
        let (io, mut peer) = duplex(256);
        let lane = open(io);
        let issue = |op| {
            let caller = lane.clone();
            tokio::spawn(async move { command(&caller, op).await })
        };
        // Separate owners, and both requests physically read before we
        // write anything. A valid second reply must not restore alignment.
        let first = issue("GET a");
        receive(&mut peer, GET).await;
        let second = issue("PING");
        receive(&mut peer, PING).await;
        let start = Instant::now();
        peer.write_all(&[bad, b"+PONG\r\n"].concat()).await.unwrap();
        for call in [first, second] {
            assert_eq!(call.await.unwrap(), Err(Error::OutcomeUnknown));
        }
        assert_eq!(start.elapsed(), Duration::ZERO);
        assert_eq!(command(&lane, "PING").await, Err(Error::NotDispatched));
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
    }
}
