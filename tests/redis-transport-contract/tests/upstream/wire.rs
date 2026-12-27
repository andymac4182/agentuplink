//! Script the peer, never the client. Exercise the same public lane paths as TCP.
use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
use tokio::time::timeout;

const PING: &[u8] = b"*1\r\n$4\r\nPING\r\n";

async fn receive(peer: &mut DuplexStream, want: &[u8]) {
    let mut bytes = vec![0; want.len()];
    peer.read_exact(&mut bytes).await.unwrap();
    assert_eq!(bytes, want);
}

// At each incomplete prefix there must still be a waiter. Once complete,
// the value must be delivered without a further byte, EOF, or a timer tick.
async fn frame(
    lane: &Lane,
    peer: &mut DuplexStream,
    wire: &[u8],
    reads: &[usize],
) -> Result<Value, Error> {
    let mut pending = std::pin::pin!(command(lane, "PING"));
    tokio::select! {
        biased;
        _ = &mut pending => panic!("completed before request"),
        () = receive(peer, PING) => {}
    }
    let mut rest = wire;
    for &n in reads.iter().cycle() {
        let (part, remaining) = rest.split_at(n.min(rest.len()));
        peer.write_all(part).await.unwrap();
        rest = remaining;
        if rest.is_empty() {
            break;
        }
        tokio::select! {
            biased;
            _ = &mut pending => panic!("completed with {} bytes missing", rest.len()),
            () = tokio::task::yield_now() => {}
        }
    }
    timeout(Duration::from_millis(20), pending)
        .await
        .expect("reply delayed")
}

async fn valid(wire: &[u8], want: Value) {
    let (io, mut peer) = duplex(16 * 1024);
    let lane = open(io);
    for sizes in [&[wire.len()][..], &[1], &[3, 1, 4, 2]] {
        let response = frame(&lane, &mut peer, wire, sizes).await.unwrap();
        assert_eq!(response, want);
    }
    assert_eq!(frame(&lane, &mut peer, b"+OK\r\n", &[1]).await, Ok(ok()));
}

async fn invalid(wire: &[u8]) {
    let (io, mut peer) = duplex(16 * 1024);
    let lane = open(io);
    assert_eq!(
        frame(&lane, &mut peer, wire, &[wire.len()]).await,
        Err(Error::OutcomeUnknown)
    );
    assert_eq!(command(&lane, "PING").await, Err(Error::NotDispatched));
}

#[tokio::test(start_paused = true)]
async fn signed_integers() {
    for literal in [
        "0",
        "007",
        "-0",
        "-9",
        "+5",
        "+0",
        "999999999999999999",
        "1000000000000000000",
        "+9223372036854775807",
        "-9223372036854775808",
        "00000000000000000000001",
    ] {
        let expected = literal.parse().unwrap();
        valid(format!(":{literal}\r\n").as_bytes(), Int(expected)).await;
        valid(
            format!("*2\r\n*1\r\n:{literal}\r\n+OK\r\n").as_bytes(),
            Array(vec![Array(vec![Int(expected)]), ok()]),
        )
        .await;
    }
    for literal in [
        "",
        "+",
        "-",
        "++2",
        "+-2",
        "-+2",
        "0+1",
        "12 ",
        " 12",
        "1 2",
        "1a",
        "1\r2",
        "9223372036854775808",
        "+9223372036854775808",
        "-9223372036854775809",
    ] {
        invalid(format!(":{literal}\r\n").as_bytes()).await;
    }
    for bad in [b"$+1\r\n".as_slice(), b"*+1\r\n", b"$-2\r\n", b"*-2\r\n"] {
        invalid(bad).await;
    }
}

#[tokio::test(start_paused = true)]
async fn nested_error_and_nulls() {
    valid(
        b"*5\r\n+OK\r\n-LOADING retry later\r\n$-1\r\n*-1\r\n*2\r\n$0\r\n\r\n*0\r\n",
        Array(vec![
            ok(),
            rejected("LOADING"),
            Bulk(None),
            NullArray,
            Array(vec![bulk(""), Array(vec![])]),
        ]),
    )
    .await;
}
