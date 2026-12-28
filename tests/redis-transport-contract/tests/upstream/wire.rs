//! Script the peer, never the client. Exercise the same public lane paths as TCP.
use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
use tokio::time::timeout;

mod alignment;
mod boundary;
mod drain;
#[cfg(feature = "upstream-seeds")]
mod seeds;

pub(super) const PING: &[u8] = b"*1\r\n$4\r\nPING\r\n";
pub(super) const GET: &[u8] = b"*2\r\n$3\r\nGET\r\n$1\r\na\r\n";

pub(super) async fn receive(peer: &mut DuplexStream, want: &[u8]) {
    let mut bytes = vec![0; want.len()];
    peer.read_exact(&mut bytes).await.unwrap();
    assert_eq!(bytes, want);
}

// Basic scripted writes. Tests requiring observed read boundaries and
// Pending use boundary::pair instead.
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

// Twin exposes its incremental parser directly. Exercise one decoder with
// growing prefixes, then another with a complete, coalesced reply.
#[cfg(not(feature = "transport"))]
fn exact_consumption(wire: &[u8], want: &Value) {
    use fixture::wire::Decoder;
    let mut decoder = Decoder::default();
    for end in 0..wire.len() {
        assert_eq!(decoder.decode_ref(&wire[..end]), Ok(None), "prefix {end}");
    }
    let (first, used) = decoder.decode_ref(wire).unwrap().unwrap();
    assert_eq!(used, wire.len());
    assert_eq!(&first.into_owned(), want);

    let next = b":93\r\n";
    let both = [wire, next].concat();
    let mut decoder = Decoder::default();
    let (first, used) = decoder.decode_ref(&both).unwrap().unwrap();
    assert_eq!(used, wire.len());
    assert_eq!(&first.into_owned(), want);
    let (last, length) = decoder.decode_ref(&both[used..]).unwrap().unwrap();
    assert_eq!((last.into_owned(), length), (Int(93), next.len()));
}

async fn valid(wire: &[u8], want: Value) {
    #[cfg(not(feature = "transport"))]
    exact_consumption(wire, &want);
    let (lane, mut peer) = boundary::pair(16 * 1024);
    for sizes in [&[wire.len()][..], &[1], &[3, 1, 4, 2]] {
        let response = peer.ping(&lane, wire, sizes).await.unwrap();
        assert_eq!(response, want);
    }
    assert_eq!(peer.ping(&lane, b"+OK\r\n", &[1]).await, Ok(ok()));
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
}

// Check the native failure before the shared adapter collapses all
// post-dispatch protocol failures into OutcomeUnknown.
async fn reject_length(wire: &[u8], split: usize) {
    #[cfg(not(feature = "transport"))]
    {
        let mut decoder = fixture::wire::Decoder::default();
        assert_eq!(decoder.decode_ref(&wire[..split]), Ok(None));
        assert_eq!(decoder.decode_ref(wire), Err(Error::OutcomeUnknown));
    }
    for first in [wire.len(), split] {
        let (lane, mut peer) = boundary::pair(wire.len());
        let sizes = [first, wire.len()];
        #[cfg(feature = "transport")]
        {
            let query = lane.0.run(transport::Request::new("PING"), end());
            let error = peer.exchange(query, 1, wire, &sizes).await.unwrap_err();
            assert_eq!(error.sent(), transport::Sent::Unknown);
            assert!(matches!(
                error.kind(),
                transport::Kind::Protocol(transport::Violation::Syntax)
            ));
        }
        #[cfg(not(feature = "transport"))]
        assert_eq!(
            peer.ping(&lane, wire, &sizes).await,
            Err(Error::OutcomeUnknown)
        );
        assert_eq!(command(&lane, "PING").await, Err(Error::NotDispatched));
    }
}

#[tokio::test(start_paused = true)]
async fn length_forms() {
    // The upstream parser treats any negative length as nil. Local clients
    // distinguish the two null kinds and accept fewer length spellings.
    for (header, expected) in [
        ("$-1\r\n", Some(Bulk(None))),
        ("*-1\r\n", Some(NullArray)),
        (
            "$-01\r\n",
            cfg!(feature = "transport").then_some(Bulk(None)),
        ),
        ("*-01\r\n", cfg!(feature = "transport").then_some(NullArray)),
        ("$-2\r\n", None),
        ("*-2\r\n", None),
        ("$-0\r\n\r\n", None),
        ("*-0\r\n", None),
        ("$-02\r\n", None),
        ("*-02\r\n", None),
        ("$+1\r\nx\r\n", None),
        ("*+1\r\n:5\r\n", None),
        ("$01\r\nx\r\n", Some(bulk("x"))),
        ("*01\r\n:5\r\n", Some(Array(vec![Int(5)]))),
        ("$00\r\n\r\n", Some(bulk(""))),
        ("*00\r\n", Some(Array(vec![]))),
    ] {
        for nested in [false, true] {
            let (wire, value) = if nested {
                (
                    format!("*2\r\n{header}+OK\r\n"),
                    expected.clone().map(|v| Array(vec![v, ok()])),
                )
            } else {
                (header.to_owned(), expected.clone())
            };
            if let Some(value) = value {
                valid(wire.as_bytes(), value).await;
            } else {
                // Split immediately after the length marker.
                reject_length(wire.as_bytes(), if nested { 5 } else { 1 }).await;
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn padded_lengths() {
    // Length fields have their own grammar. Test one byte and a one-item
    // array with different amounts of header padding.
    let limit = if cfg!(feature = "transport") {
        19
    } else {
        4096
    };
    for digits in [18, 19, 20, 21, 4096, 4097] {
        let length = format!("{:0digits$}", 1);
        for (header, want) in [
            (format!("${length}\r\nx\r\n"), bulk("x")),
            (format!("*{length}\r\n:5\r\n"), Array(vec![Int(5)])),
        ] {
            for (wire, expected) in [
                (header.clone(), want.clone()),
                (format!("*2\r\n{header}+OK\r\n"), Array(vec![want, ok()])),
            ] {
                if digits > limit {
                    // The first excess digit suffices. No CRLF, body, sibling
                    // or EOF should be necessary to retire the connection.
                    let split = wire.find(&length).unwrap() + limit;
                    reject_length(&wire.as_bytes()[..=split], split).await;
                    reject_length(wire.as_bytes(), split).await;
                } else {
                    valid(wire.as_bytes(), expected).await;
                }
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn numeric_line_limit() {
    for zeroes in [4094, 4095, 4096] {
        let wire = format!(":{}1\r\n", "0".repeat(zeroes));
        #[cfg(not(feature = "transport"))]
        if zeroes == 4096 {
            // The first non-padding digit already exceeds the line limit.
            // Neither CRLF nor an additional read is necessary for failure.
            let prefix = &wire.as_bytes()[..zeroes + 2];
            let mut decoder = fixture::wire::Decoder::default();
            assert_eq!(decoder.decode_ref(&prefix[..zeroes + 1]), Ok(None));
            assert_eq!(decoder.decode_ref(prefix), Err(Error::OutcomeUnknown));
            let (lane, mut peer) = boundary::pair(wire.len());
            assert_eq!(
                peer.ping(&lane, prefix, &[zeroes + 1, 1]).await,
                Err(Error::OutcomeUnknown)
            );
            assert_eq!(command(&lane, "PING").await, Err(Error::NotDispatched));
            invalid(wire.as_bytes()).await;
            continue;
        }
        valid(wire.as_bytes(), Int(1)).await;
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

// The generated tree is the oracle, including null kind and error positions.
pub(super) fn encode(value: &Value, bytes: &mut Vec<u8>) {
    use std::io::Write;
    match value {
        Simple(s) => {
            bytes.push(b'+');
            bytes.extend(s);
            bytes.extend(b"\r\n");
        }
        Bulk(Some(s)) => {
            bytes.push(b'$');
            write!(bytes, "{}\r\n", s.len()).unwrap();
            bytes.extend(s);
            bytes.extend(b"\r\n");
        }
        Bulk(None) => bytes.extend(b"$-1\r\n"),
        Int(i) => write!(bytes, ":{i}\r\n").unwrap(),
        NullArray => bytes.extend(b"*-1\r\n"),
        Array(items) => {
            write!(bytes, "*{}\r\n", items.len()).unwrap();
            for value in items {
                encode(value, bytes);
            }
        }
        Value::Rejected(code) => write!(bytes, "-{code} message\r\n").unwrap(),
    }
}

fn tree(seed: &mut u32, depth: usize) -> Value {
    *seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
    let n = *seed;
    match (n >> 16) % 12 {
        0 => Bulk(None),
        1 => NullArray,
        2 => ok(),
        3 => Simple(format!("sample {n}").into_bytes()),
        4 => Int(i64::from(n as i32)),
        5 => rejected("WRONGTYPE"),
        6 => bulk(""),
        7 => Array(vec![]),
        8..=10 if depth > 0 => Array((0..n % 6).map(|_| tree(seed, depth - 1)).collect()),
        _ => bulk(n.to_le_bytes().repeat((n % 7) as usize)),
    }
}

#[tokio::test(start_paused = true)]
async fn generated_round_trips() {
    let (lane, mut peer) = boundary::pair(16 * 1024);
    let mut seed = 913;
    for _ in 0..512 {
        let value = tree(&mut seed, 4);
        let mut bytes = Vec::new();
        encode(&value, &mut bytes);
        #[cfg(not(feature = "transport"))]
        exact_consumption(&bytes, &value);
        let want = match value {
            Value::Rejected(code) => Err(Error::Server(code)),
            value => Ok(value),
        };
        for reads in [&[bytes.len()][..], &[1, 1 + seed as usize % 31, 3, 7]] {
            assert_eq!(peer.ping(&lane, &bytes, reads).await, want);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn error_boundaries() {
    let (lane, mut peer) = boundary::pair(256);
    for (wire, want) in [
        (
            b"-ERR detail\r\n".as_slice(),
            Err(Error::Server("ERR".into())),
        ),
        (
            b"*2\r\n-ERR inner\r\n:11\r\n",
            Ok(Array(vec![rejected("ERR"), Int(11)])),
        ),
        (
            b"*2\r\n*1\r\n-WRONGTYPE inner\r\n+OK\r\n",
            Ok(Array(vec![Array(vec![rejected("WRONGTYPE")]), ok()])),
        ),
    ] {
        for width in 1..=wire.len() {
            assert_eq!(peer.ping(&lane, wire, &[width]).await, want);
        }
        for widths in [&[1, 2][..], &[2, 1], &[3, 1, 4], &[5, 2]] {
            assert_eq!(peer.ping(&lane, wire, widths).await, want);
        }
    }
    assert_eq!(peer.ping(&lane, b":-18\r\n", &[1]).await, Ok(Int(-18)));
}

#[tokio::test(start_paused = true)]
async fn every_chunk_and_mixed_errors() {
    let values = [
        bulk(b"h\0\xff\r\n"),
        ok(),
        Int(-9),
        Array(vec![
            bulk("x"),
            rejected("ERR"),
            Array(vec![Bulk(None), NullArray]),
        ]),
        rejected("MOVED"),
        rejected("TRYAGAIN"),
        Bulk(None),
        Int(8),
    ];
    let mut bytes = Vec::new();
    for item in &values {
        encode(item, &mut bytes);
    }
    let commands = vec![args("PING"); values.len()];
    for n in 1..=bytes.len() {
        let (lane, mut peer) = boundary::pair(512);
        let response = peer
            .exchange(pipeline(&lane, &commands), values.len(), &bytes, &[n])
            .await;
        assert_eq!(response.unwrap(), values);
        assert_eq!(peer.ping(&lane, b":11\r\n", &[1]).await, Ok(Int(11)));
    }
}

#[tokio::test(start_paused = true)]
async fn aggregate_boundaries() {
    let tree = Array(vec![
        Array(vec![bulk([0, 255, b'\r', b'\n']), Int(i64::MIN)]),
        Array(vec![rejected("LOADING"), ok(), rejected("MOVED")]),
        NullArray,
        bulk([0u8; 4097]),
    ]);
    let mut bytes = Vec::new();
    encode(&tree, &mut bytes);
    valid(&bytes, tree).await;
    let max = if cfg!(feature = "transport") { 16 } else { 24 };
    for depth in [max - 1, max, max + 1] {
        let mut wire = b"*1\r\n".repeat(depth);
        wire.extend(b":1\r\n");
        if depth > max {
            invalid(&wire).await;
        } else {
            valid(&wire, (0..depth).fold(Int(1), |v, _| Array(vec![v]))).await;
        }
    }
    for count in [9, 10, 99, 100] {
        let data = Array((0..count).map(|i| bulk([i; 15])).collect());
        let mut bytes = Vec::new();
        encode(&data, &mut bytes);
        valid(&bytes, data).await;
    }
}

#[tokio::test(start_paused = true)]
async fn long_line_limit() {
    let limit = if cfg!(feature = "transport") {
        65536
    } else {
        4096
    };
    for size in [5000, limit, limit + 1] {
        let mut wire = vec![b'+'];
        wire.resize(size + 1, b'x');
        wire.extend(b"\r\n");
        if size > limit {
            invalid(&wire).await;
        } else {
            let (lane, mut peer) = boundary::pair(wire.len());
            for reads in [&[wire.len()][..], &[7]] {
                assert_eq!(
                    peer.ping(&lane, &wire, reads).await,
                    Ok(Simple(vec![b'x'; size]))
                );
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn malformed_element_is_terminal() {
    // A bad marker needs no newline. A malformed nested number fails
    // before a still-missing sibling or a timeout can explain the error.
    for (prefix, invalid) in [
        (b"".as_slice(), b"?".as_slice()),
        (b"*2\r\n+x\r\n", b"?"),
        (b"*2\r\n*1\r\n:3\r\n", b"?"),
        (b"*3\r\n:4\r\n", b":nope\r\n"),
    ] {
        let mut bytes = [prefix, invalid].concat();
        if invalid == b"?" {
            bytes.extend([b'x'; 1000]);
        }
        #[cfg(not(feature = "transport"))]
        {
            let mut decoder = fixture::wire::Decoder::default();
            assert_eq!(decoder.decode_ref(prefix), Ok(None));
            assert_eq!(decoder.decode_ref(&bytes), Err(Error::OutcomeUnknown));
        }
        let (lane, mut peer) = boundary::pair(bytes.len());
        let cut = if prefix.is_empty() {
            bytes.len()
        } else {
            prefix.len()
        };
        assert_eq!(
            peer.ping(&lane, &bytes, &[cut, bytes.len()]).await,
            Err(Error::OutcomeUnknown)
        );
        assert_eq!(command(&lane, "PING").await, Err(Error::NotDispatched));
    }
    for wire in [
        &b"?"[..],
        b"*2\r\n+ok\r\n?",
        b"*2\r\n*1\r\n:7\r\n?",
        b"*3\r\n:9\r\n:nope\r\n",
        b":\xFF\r\n",
        b"$\xFF\r\n",
        b"*\xFF\r\n",
        b"$2\r\nabcdef\r\n",
        b"+bad\n",
        b"$1\r\n0\r!",
        b"-ERR\rx",
        b"*\r\n",
        b"$-2\r\n",
    ] {
        invalid(wire).await;
    }
}

#[tokio::test(start_paused = true)]
async fn refuses_resp3() {
    // Neither client can negotiate RESP3. Its markers must never shift
    // another caller's reply into the position of the rejected one.
    for wire in [
        &b"_\r\n"[..],
        b",4.25\r\n",
        b"*3\r\n,inf\r\n,-inf\r\n,nan\r\n",
        b"#t\r\n",
        b"#f\r\n",
        b"(18446744073709551616\r\n",
        b"!3\r\nERR\r\n",
        b"!-1\r\n",
        b"=5\r\ntxt:x\r\n",
        b"%1\r\n+k\r\n+v\r\n",
        b"~1\r\n+x\r\n",
        b"|0\r\n:5\r\n",
        b">2\r\n+invalidate\r\n*1\r\n+x\r\n",
        b">3\r\n+message\r\n+c\r\n+x\r\n",
        b"*1\r\n%1\r\n+k\r\n~0\r\n",
        b"*2\r\n:1\r\n#t\r\n",
    ] {
        invalid(wire).await;
    }
}

#[tokio::test(start_paused = true)]
async fn truncated_or_clean_end() {
    let message = b"*2\r\n$4\r\nx\r\ny\r\n+OK\r\n";
    for n in 0..=message.len() {
        let (io, mut peer) = duplex(128);
        let lane = open(io);
        let (got, ()) = tokio::join!(command(&lane, "PING"), async move {
            receive(&mut peer, PING).await;
            peer.write_all(&message[..n]).await.unwrap();
        });
        if n < message.len() {
            assert_eq!(got, Err(Error::OutcomeUnknown));
        } else {
            assert_eq!(got, Ok(Array(vec![bulk("x\r\ny"), ok()])));
        }
        for _ in 0..2 {
            assert_eq!(command(&lane, "PING").await, Err(Error::NotDispatched));
        }
    }
}

#[tokio::test(start_paused = true)]
async fn completed_error_once() {
    for (error, code) in [
        (b"-ERR\r\n".as_slice(), "ERR"),
        (b"-ERR invalid argument\r\n", "ERR"),
        (b"-WRONGTYPE mismatch\r\n", "WRONGTYPE"),
        (b"-TRYAGAIN later\r\n", "TRYAGAIN"),
    ] {
        let (io, mut peer) = duplex(256);
        let lane = open(io);
        let mut observed = vec![0; GET.len() + PING.len()];
        let start = Instant::now();
        let (reply, ()) = tokio::join!(command(&lane, "GET a"), async {
            peer.read_exact(&mut observed[..GET.len()]).await.unwrap();
            assert_eq!(&observed[..GET.len()], GET);
            peer.write_all(error).await.unwrap();
        });
        assert_eq!(reply, Err(Error::Server(code.into())));
        assert_eq!(start.elapsed(), Duration::ZERO);
        // A delayed retry must not be mistaken for a new caller.
        assert!(
            timeout(Duration::from_millis(100), peer.read_u8())
                .await
                .is_err()
        );
        let (next, ()) = tokio::join!(command(&lane, "PING"), async {
            peer.read_exact(&mut observed[GET.len()..]).await.unwrap();
            assert_eq!(&observed[GET.len()..], PING);
            peer.write_all(b"+PONG\r\n").await.unwrap();
        });
        assert_eq!(next, Ok(Simple(b"PONG".to_vec())));
        drop(lane);
        timeout(Duration::from_millis(20), peer.read_to_end(&mut observed))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(observed.windows(GET.len()).filter(|w| *w == GET).count(), 1);
        assert_eq!(observed, [GET, PING].concat());
    }
}

#[tokio::test(start_paused = true)]
async fn error_codes_are_answers() {
    let (io, mut peer) = duplex(512);
    let lane = open(io);
    for message in [
        "ERR DB index is out of range",
        "ERR invalid integer",
        "ERR",
        "LOADING warming",
        "MOVED 7 127.0.0.1:1",
        "ASK 21 127.0.0.1:1",
        "TRYAGAIN later",
        "WRONGTYPE mismatch",
        "CROSSSLOT split",
        "NOSCRIPT missing",
        "EXECABORT discarded",
        "NOPERM denied",
        "WRONGPASS invalid",
        "ERR (ERR_IAM_EXHAUSTED) synthetic quota reached",
        "READONLY readonly replica",
    ] {
        let wire = format!("-{message}\r\n");
        let code = message.split_ascii_whitespace().next().unwrap();
        let reply = frame(&lane, &mut peer, wire.as_bytes(), &[1, 2]).await;
        assert_eq!(reply, Err(Error::Server(code.into())));
        assert_eq!(
            frame(&lane, &mut peer, b"+PONG\r\n", &[2]).await,
            Ok(Simple(b"PONG".to_vec()))
        );
    }
}

#[tokio::test(start_paused = true)]
async fn absent_codes() {
    let (io, mut peer) = duplex(512);
    let lane = open(io);
    // Twin keeps the first token. Transport exposes only a valid uppercase
    // code. Neither a missing nor an unrecognized code may turn into ERR.
    let mixed = if cfg!(feature = "transport") {
        ""
    } else {
        "Mixed"
    };
    for (line, code) in [
        (" detail", ""),
        ("Mixed detail", mixed),
        ("ERR detail", "ERR"),
    ] {
        let wire = format!("-{line}\r\n");
        assert_eq!(
            frame(&lane, &mut peer, wire.as_bytes(), &[1]).await,
            Err(Error::Server(code.into()))
        );
    }
    assert_eq!(
        frame(
            &lane,
            &mut peer,
            b"*3\r\n- detail\r\n-Mixed detail\r\n-ERR detail\r\n",
            &[2]
        )
        .await,
        Ok(Array(vec![rejected(""), rejected(mixed), rejected("ERR")]))
    );
    assert_eq!(frame(&lane, &mut peer, b"+OK\r\n", &[1]).await, Ok(ok()));
}

#[tokio::test(start_paused = true)]
async fn packed_arguments() {
    let (io, mut peer) = duplex(1024);
    let lane = open(io);
    let mut commands = vec![
        vec![b"SET".to_vec(), b"a b\0".to_vec(), b"42".to_vec()],
        vec![b"ECHO".to_vec(), vec![]],
        vec![
            b"HSET".to_vec(),
            b"x".to_vec(),
            b"a".to_vec(),
            b"b\0\xff\r\n".to_vec(),
        ],
        args("MGET a 512 b 1"),
        args("MGET one 42 abc def 512"),
        vec![b"MGET".to_vec(), vec![0, 42, 255], vec![0, 42, 255]],
        args("MGET 1 255"),
    ];
    for size in [0, 1, 9, 10, 99, 100] {
        commands.push(vec![b"GET".to_vec(), vec![b'z'; size]]);
    }
    for size in [8, 9, 98, 99, 1000] {
        let mut many = args("MGET");
        many.extend((0..size).map(|n| format!("{n}").into_bytes()));
        commands.push(many);
    }
    for size in [8192, 8191, 8192] {
        commands.push(vec![b"ECHO".to_vec(), vec![42; size]]);
    }
    let mut wire = Vec::new();
    for cmd in &commands {
        #[cfg(not(feature = "transport"))]
        let before = wire.len();
        encode(&Array(cmd.iter().map(bulk).collect()), &mut wire);
        #[cfg(not(feature = "transport"))]
        {
            use fixture::wire::{Limits, pack, packed_len, packed_len_with};
            let size = wire.len() - before;
            let bounded = |request| Limits {
                request,
                ..Default::default()
            };
            assert_eq!(packed_len(cmd), Ok(size));
            assert_eq!(packed_len_with(cmd, bounded(size)), Ok(size));
            assert_eq!(
                packed_len_with(cmd, bounded(size - 1)),
                Err(Error::NotDispatched)
            );
            let mut packed = Vec::with_capacity(size + 1);
            packed.push(0xab);
            let initial = packed.as_ptr();
            pack(cmd, &mut packed);
            assert_eq!(packed.as_ptr(), initial);
            assert_eq!(packed[0], 0xab);
            assert_eq!(&packed[1..], &wire[before..]);
        }
    }
    let (response, ()) = timeout(Duration::from_secs(1), async {
        tokio::join!(pipeline(&lane, &commands), async {
            receive(&mut peer, &wire).await;
            peer.write_all(&b"+OK\r\n".repeat(commands.len()))
                .await
                .unwrap();
        })
    })
    .await
    .unwrap();
    assert_eq!(response.unwrap(), vec![ok(); commands.len()]);
    assert_eq!(frame(&lane, &mut peer, b":2\r\n", &[2]).await, Ok(Int(2)));
}

#[tokio::test(start_paused = true)]
async fn wide_arrays() {
    let numbers: Vec<_> = (0..1000).map(|i| bulk(i.to_string())).collect();
    let octets: Vec<_> = (0..1000).map(|i| (i % 256) as u8).collect();
    for value in [
        Array(numbers),
        bulk(&octets),
        Array(octets.iter().map(|b| Int(i64::from(*b))).collect()),
        Array(vec![]),
        Bulk(None),
        NullArray,
    ] {
        let mut wire = Vec::new();
        encode(&value, &mut wire);
        let (io, mut peer) = duplex(16384);
        let lane = open(io);
        let got = frame(&lane, &mut peer, &wire, &[37, 512, 13]).await;
        assert_eq!(got, Ok(value));
    }
}

#[tokio::test(start_paused = true)]
async fn incomplete_bulk_at_eof() {
    for wire in [
        b"$10\r\n0123456789".as_slice(),
        b"$6\r\nabc\r\n",
        b"+OK\r",
        b"$3\r\nabc\r",
    ] {
        let (io, mut peer) = duplex(128);
        let lane = open(io);
        let (got, ()) = tokio::join!(command(&lane, "PING"), async move {
            receive(&mut peer, PING).await;
            peer.write_all(wire).await.unwrap();
        });
        assert_eq!(got, Err(Error::OutcomeUnknown));
        assert_eq!(command(&lane, "PING").await, Err(Error::NotDispatched));
    }
}

fn limited(io: DuplexStream, limit: usize) -> Lane {
    #[cfg(feature = "transport")]
    return Lane(transport::share_verified(
        io,
        transport::SharedConfig {
            reply: transport::ReplyLimits {
                bytes: limit,
                ..Default::default()
            },
            ..Default::default()
        },
    ));
    #[cfg(not(feature = "transport"))]
    fixture::Session::with_config(
        io,
        fixture::Config {
            limits: fixture::wire::Limits {
                frame: limit,
                ..Default::default()
            },
            ..Default::default()
        },
    )
    .unwrap()
    .into_lane()
    .unwrap()
}

// Hold the peer open, with no remaining bytes and no input timer. The
// outer deadline also bounds a regression that never issues the request.
async fn at_cap<T>(
    query: impl Future<Output = T>,
    peer: &mut DuplexStream,
    count: usize,
    input: &[u8],
) -> T {
    let start = Instant::now();
    let (result, ()) = timeout(Duration::from_millis(50), async {
        tokio::join!(query, async {
            receive(peer, &PING.repeat(count)).await;
            peer.write_all(input).await.unwrap();
        })
    })
    .await
    .expect("missing dispatch or delayed reply at the byte limit");
    assert_eq!(start.elapsed(), Duration::ZERO, "waited for a timer");
    result
}

#[tokio::test(start_paused = true)]
async fn incomplete_at_cap() {
    let (io, mut peer) = duplex(128);
    let lane = limited(io, 21);
    // All 21 bytes fit when they include the terminator.
    let exact = format!(":{}1\r\n", "0".repeat(17));
    assert_eq!(exact.len(), 21);
    assert_eq!(
        frame(&lane, &mut peer, exact.as_bytes(), &[21]).await,
        Ok(Int(1))
    );

    // Keep the stream open. There is no room left for the CRLF.
    let prefix = format!(":{}", "0".repeat(20));
    assert_eq!(prefix.len(), 21);
    #[cfg(not(feature = "transport"))]
    {
        let mut decoder = fixture::wire::Decoder::new(fixture::wire::Limits {
            frame: 21,
            ..Default::default()
        });
        assert_eq!(decoder.decode_ref(&prefix.as_bytes()[..20]), Ok(None));
        assert_eq!(
            decoder.decode_ref(prefix.as_bytes()),
            Err(Error::OutcomeUnknown)
        );
    }
    #[cfg(feature = "transport")]
    let query = lane.0.run(transport::Request::new("PING"), end());
    #[cfg(not(feature = "transport"))]
    let query = command(&lane, "PING");
    let result = at_cap(query, &mut peer, 1, prefix.as_bytes()).await;
    #[cfg(feature = "transport")]
    {
        let failure = result.unwrap_err();
        assert_eq!(failure.sent(), transport::Sent::Unknown);
        assert!(matches!(
            failure.kind(),
            transport::Kind::Protocol(transport::Violation::Limit)
        ));
    }
    #[cfg(not(feature = "transport"))]
    assert_eq!(result, Err(Error::OutcomeUnknown));
    assert_eq!(command(&lane, "PING").await, Err(Error::NotDispatched));
}

#[cfg(feature = "transport")]
fn pipeline_result(
    answer: Result<transport::Reply, transport::Error>,
) -> Result<Vec<Value>, Error> {
    answer
        .map(|reply| reply.values().map(adapter::owned).collect())
        .map_err(|error| {
            assert_eq!(error.stage(), transport::Stage::Reply);
            assert_eq!(error.sent(), transport::Sent::Unknown);
            assert_eq!(
                error.kind(),
                &transport::Kind::Protocol(transport::Violation::Limit)
            );
            failure(error)
        })
}

#[cfg(feature = "transport")]
async fn leased_at_cap(bytes: &[u8], limit: usize) -> Result<Vec<Value>, Error> {
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    let factory = transport::Factory::new(
        setup::TestDial(tx),
        Default::default(),
        transaction::Ping,
        Default::default(),
    );
    let pool = transport::Leases::new(
        std::sync::Arc::new(factory),
        transport::LeaseConfig {
            connections: 1,
            reply: transport::ReplyLimits {
                bytes: limit,
                ..Default::default()
            },
            ..Default::default()
        },
    );
    let (lease, mut peer) = timeout(Duration::from_millis(50), async {
        tokio::join!(pool.lease(end()), async {
            let mut peer = rx.recv().await.unwrap();
            receive(&mut peer, PING).await;
            peer.write_all(b"+PONG\r\n").await.unwrap();
            peer
        })
    })
    .await
    .unwrap();
    let mut lease = lease.unwrap();
    let query = lease.run(request(&[args("PING"), args("PING")]), end());
    let result = pipeline_result(at_cap(query, &mut peer, 2, bytes).await);
    let next = lease.run(transport::Request::new("PING"), end());
    if result.is_ok() {
        let reply = at_cap(next, &mut peer, 1, b":7\r\n").await.unwrap();
        assert_eq!(adapter::owned(reply.value()), Int(7));
    } else {
        assert_eq!(failure(next.await.unwrap_err()), Error::NotDispatched);
    }
    result
}

#[tokio::test(start_paused = true)]
async fn pipeline_at_cap() {
    const LIMIT: usize = 9;
    for (bytes, complete) in [
        (b":2\r\n:30\r\n".as_slice(), true),
        (b":2\r\n:0000", false),
        (b":123456\r\n:", false),
        // A complete first reply consumes the entire budget. Neither
        // client can fit the second reply, even if the peer stays open.
        (b":123456\r\n", false),
        (b"+123456\r\n", false),
        (b"-ERR xx\r\n", false),
        (b"$3\r\nabc\r\n", false),
        (b"*1\r\n$-1\r\n", false),
    ] {
        let (io, mut peer) = duplex(128);
        #[cfg(feature = "transport")]
        let lane = limited(io, LIMIT);
        #[cfg(not(feature = "transport"))]
        let lane = fixture::Session::with_config(
            io,
            fixture::Config {
                reply_bytes: LIMIT,
                ..Default::default()
            },
        )
        .unwrap()
        .into_lane()
        .unwrap();
        let pair = [args("PING"), args("PING")];
        #[cfg(feature = "transport")]
        let query = async { pipeline_result(lane.0.run(request(&pair), end()).await) };
        #[cfg(not(feature = "transport"))]
        let query = pipeline(&lane, &pair);
        let result = at_cap(query, &mut peer, 2, bytes).await;
        #[cfg(feature = "transport")]
        assert_eq!(leased_at_cap(bytes, LIMIT).await, result);
        if complete {
            assert_eq!(result.unwrap(), [Int(2), Int(30)]);
            assert_eq!(frame(&lane, &mut peer, b":7\r\n", &[1]).await, Ok(Int(7)));
        } else {
            assert_eq!(result, Err(Error::OutcomeUnknown));
            assert_eq!(command(&lane, "PING").await, Err(Error::NotDispatched));
        }
    }
}

#[tokio::test(start_paused = true)]
async fn padded_integer_budget() {
    let wire = format!("*2\r\n:+{}42\r\n:5\r\n", "0".repeat(160)).into_bytes();
    for limit in [wire.len(), wire.len() - 1] {
        for split in [0, 1, 6, 31, 163, wire.len() - 2] {
            let (io, mut peer) = duplex(512);
            let lane = limited(io, limit);
            let result = frame(&lane, &mut peer, &wire, &[split, wire.len()]).await;
            if limit == wire.len() {
                assert_eq!(result, Ok(Array(vec![Int(42), Int(5)])));
                assert_eq!(frame(&lane, &mut peer, b":9\r\n", &[1]).await, Ok(Int(9)));
            } else {
                assert_eq!(result, Err(Error::OutcomeUnknown));
                assert_eq!(command(&lane, "PING").await, Err(Error::NotDispatched));
            }
        }
    }
}
