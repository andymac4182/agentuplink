//! These clients accept bytes. Conversion to application types is deliberately
//! kept on the caller side. Only preservation of the wire value is a contract.
use super::*;
use tokio::io::{AsyncWriteExt, duplex};

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn forms() {
    let redis = Redis::start().await;
    let lane = redis.lane().await;
    let octets: Vec<u8> = (0..1000).map(|n| (n % 256) as u8).collect();
    for data in [
        b"" as &[u8],
        b"0",
        b"42",
        b"-21659123450123.765432109876543",
        b"-10203040506070809010203040506.00100100100100100100",
        b"-340282366920938463463374607431768211457",
        b"340282366920938463463374607431768211457",
        b"\x01\x80\x04\x02",
        b"abc\0def",
        b"\x9a\xc4\xb6\x35\x19\x77\x42\xce\x81\x20\x24\xad\x03\x90\x02\xc0",
        &octets,
    ] {
        assert_eq!(raw(&lane, &[b"SET", b"value", data]).await, Ok(ok()));
        assert_eq!(run(&lane, "GET value").await, bulk(data));
    }
    check(
        &lane,
        &[("EXISTS value", Int(1)), ("EXISTS absent", Int(0))],
    )
    .await;
    redis.close().unwrap();
}

// Compare the owned query with a retained reply after consuming another
// complete frame. This also catches an incorrect advance through nested values.
pub(super) async fn compare(want: Value) -> Value {
    let later = Array(vec![
        bulk(b"\xff\0different\r\n"),
        Array(vec![Int(-77), Bulk(None), rejected("BUSY")]),
    ]);
    assert_ne!(want, later);
    let mut original = Vec::new();
    let mut replacement = Vec::new();
    wire::encode(&want, &mut original);
    wire::encode(&later, &mut replacement);
    let (io, mut peer) = duplex(1024);
    let lane = open(io);
    let exchange = async {
        #[cfg(feature = "transport")]
        let first = lane
            .0
            .run(transport::Request::new("PING"), end())
            .await
            .unwrap();
        #[cfg(not(feature = "transport"))]
        let first = lane.query_view_before(&[b"PING"], end()).await.unwrap();
        assert_eq!(run(&lane, "PING").await, later);
        // Materialize only after the driver has consumed the distinct frame.
        #[cfg(feature = "transport")]
        let held = adapter::owned(first.value());
        #[cfg(not(feature = "transport"))]
        let held = first.view().into_owned();
        assert_eq!(held, want);
        held
    };
    let (result, ()) = tokio::join!(exchange, async {
        for data in [original, replacement] {
            wire::receive(&mut peer, wire::PING).await;
            peer.write_all(&data).await.unwrap();
        }
    });
    result
}

#[tokio::test(start_paused = true)]
async fn retained() {
    for value in [
        Array(vec![
            bulk("master"),
            Int(101),
            Array(vec![
                list(&["127.0.0.1", "7001", "97"]),
                list(&["127.0.0.1", "7002", "99"]),
            ]),
        ]),
        Array(vec![
            bulk("slave"),
            bulk("127.0.0.1"),
            Int(7000),
            bulk("connect"),
            Int(-1),
        ]),
        Array(vec![
            bulk("slave"),
            bulk("127.0.0.1"),
            Int(7000),
            bulk("connected"),
            Int(101),
        ]),
        Array(vec![bulk("sentinel"), list(&["a", "b", "c", "d"])]),
        bulk(b"\x80\0first\r\n\xff"),
        bulk("# header\r\nname:item\r\ncount:17\r\n"),
        Array(vec![
            list(&["a", "b", "c", "d"]),
            list(&["1", "2", "3"]),
            list(&["e", "f"]),
            list(&["4"]),
        ]),
        Array(vec![list(&["1", "2", "3"])]),
        Array(vec![
            bulk("one"),
            Array(vec![Int(2)]),
            Array(vec![]),
            NullArray,
        ]),
        Array(vec![
            Int(42),
            ok(),
            Int(0),
            Simple(b"s\0t".to_vec()),
            bulk([1, 2, 3, 4]),
            Bulk(None),
        ]),
        Array(vec![rejected("WRONGTYPE"), Array(vec![Int(-1)])]),
    ] {
        compare(value).await;
    }
}

fn check_number<T: std::str::FromStr + TryFrom<i64> + Eq + std::fmt::Debug>(i: i64, text: &str) {
    assert_eq!(T::try_from(i).ok(), text.parse::<T>().ok());
}

#[tokio::test(start_paused = true)]
async fn integer_projection() {
    let mut samples = vec![i64::MIN, i64::MAX, -2, -1, 0, 1, 42, 300];
    for bit in [7, 8, 15, 16, 31, 32] {
        let m = 1i64 << bit;
        samples.extend([-m - 1, -m, -m + 1, m - 1, m, m + 1]);
    }
    for expected in samples {
        let fields = array(compare(Array(vec![Int(expected), bulk(expected.to_string())])).await);
        let [Int(i), Bulk(Some(b))] = fields.as_slice() else {
            panic!("lost numeric representation")
        };
        let text = std::str::from_utf8(b).unwrap();
        assert_eq!(*i, expected);
        check_number::<u8>(*i, text);
        check_number::<i8>(*i, text);
        check_number::<u16>(*i, text);
        check_number::<i16>(*i, text);
        check_number::<u32>(*i, text);
        check_number::<i32>(*i, text);
        check_number::<u64>(*i, text);
        check_number::<i64>(*i, text);
        check_number::<u128>(*i, text);
        check_number::<i128>(*i, text);
        check_number::<usize>(*i, text);
        check_number::<isize>(*i, text);
    }
}

// Pass the containers themselves through each client's generic byte API.
// Going through raw() would convert them all to Vec<u8> in the adapter.
async fn echo<A: AsRef<[u8]>>(lane: &Lane, fields: [A; 2], expected: &[u8]) {
    #[cfg(feature = "transport")]
    let got = {
        let [verb, argument] = fields;
        let request =
            transport::Request::new(std::str::from_utf8(verb.as_ref()).unwrap()).arg(argument);
        adapter::owned(lane.0.run(request, end()).await.unwrap().value())
    };
    #[cfg(not(feature = "transport"))]
    let got = lane.query_args_before(&fields, end()).await.unwrap();
    assert_eq!(got, bulk(expected));
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn byte_containers() {
    use std::{borrow::Cow, rc::Rc, sync::Arc};
    let server = Redis::start().await;
    let lane = server.lane().await;
    let data = &[0, 2, 0xff, b'\n', b'\r'][..];
    let pair = [b"ECHO".as_slice(), data];
    echo(&lane, pair, data).await;
    echo(&lane, pair.map(Vec::from), data).await;
    echo(&lane, pair.map(Cow::Borrowed), data).await;
    echo(&lane, pair.map(|x| Cow::<[u8]>::Owned(x.to_vec())), data).await;
    echo(&lane, pair.map(Box::<[u8]>::from), data).await;
    echo(&lane, pair.map(Rc::<[u8]>::from), data).await;
    echo(&lane, pair.map(Arc::<[u8]>::from), data).await;
    echo(&lane, ["ECHO", "redis 🦀"], "redis 🦀".as_bytes()).await;
    echo(&lane, ["ECHO", "line two"].map(String::from), b"line two").await;
    server.close().unwrap();
}

#[cfg(feature = "transport")]
#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn integer_arguments() {
    let server = Redis::start().await;
    let lane = server.lane().await;
    for n in [0, 42, 512, -1, i64::MIN, i64::MAX] {
        let request = transport::Request::new("SET")
            .arg("whole")
            .number(n)
            .and("MGET")
            .args(["whole", "absent"]);
        let response = lane.0.run(request, end()).await.unwrap();
        let values: Vec<_> = response.values().map(adapter::owned).collect();
        assert_eq!(values, [ok(), Array(vec![bulk(n.to_string()), Bulk(None)])]);
    }
    server.close().unwrap();
}

// Twin can construct a single field from two byte slices at submission.
// Compare that public path with complete fields without invoking the adapter.
#[cfg(not(feature = "transport"))]
#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn two_piece_argument() {
    let server = Redis::start().await;
    let lane = server.lane().await;
    for (prefix, suffix) in [
        (b"".as_slice(), b"".as_slice()),
        (b"", b"suffix"),
        (b"prefix", b""),
        (b"one", b"two"),
        (b"binary\r\n", b"\0\xff"),
    ] {
        let reply = lane
            .query_prefixed_with(&[b"ECHO", suffix], 1, prefix, |frame| frame.into_owned())
            .await
            .unwrap();
        let whole = [prefix, suffix].concat();
        assert_eq!(reply, bulk(&whole));
        assert_eq!(
            reply,
            lane.query_args(&[b"ECHO".as_slice(), &whole])
                .await
                .unwrap()
        );
    }

    let fields: &[&[u8]] = &[b"SET", b"id", b"body"];
    for index in [0, 3, usize::MAX] {
        assert_eq!(
            lane.query_prefixed_with(fields, index, b"pre", |frame| frame.into_owned())
                .await,
            Err(Error::NotDispatched)
        );
    }
    assert_eq!(run(&lane, "EXISTS id").await, Int(0));
    for index in [1, 2] {
        assert_eq!(
            lane.query_prefixed_with(fields, index, b"pre", |frame| frame.into_owned())
                .await,
            Ok(ok())
        );
    }
    assert_eq!(
        run(&lane, "MGET preid id").await,
        list(&["body", "prebody"])
    );
    server.close().unwrap();
}
