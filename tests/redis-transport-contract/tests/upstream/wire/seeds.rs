//! Replay the pinned data files as replies to ordinary PINGs. No upstream
//! program or parser is involved. See ../../../upstream/LICENSE.redis-rs.
use super::*;

fn input(name: &str) -> Vec<u8> {
    let path = std::env::var_os("REDIS_CONTRACT_SEEDS")
        .expect("use upstream/audit.py --run to extract the pinned parser inputs");
    std::fs::read(std::path::Path::new(&path).join(name)).unwrap()
}

fn triple() -> Value {
    Array(vec![Int(1), Bulk(None), bulk("hi")])
}

// One test name per input. The crosswalk requires the exact name, including
// for the unsupported types that only earn a refusal check.
macro_rules! sample {
    ($name:ident, $check:ident $(, $arg:expr)*) => {
        #[tokio::test(start_paused = true)]
        async fn $name() {
            let data = input(&stringify!($name).replace('_', "-"));
            $check(&data $(, $arg)*).await;
        }
    };
}

sample!(array, valid, triple());
sample!(array_null, valid, NullArray);
sample!(bulkstring, valid, bulk("foobar"));
sample!(bulkstring_null, valid, Bulk(None));
sample!(integer, valid, Int(1337));
sample!(string, valid, ok());

#[tokio::test(start_paused = true)]
async fn error() {
    let (io, mut peer) = duplex(128);
    let lane = open(io);
    assert_eq!(
        frame(&lane, &mut peer, &input("error"), &[1]).await,
        Err(Error::Server("ERR".into()))
    );
    assert_eq!(
        frame(&lane, &mut peer, &input("integer"), &[2]).await,
        Ok(Int(1337))
    );
}

async fn truncated(data: &[u8]) {
    let (io, mut peer) = duplex(128);
    let lane = open(io);
    let (got, ()) = tokio::join!(command(&lane, "PING"), async move {
        receive(&mut peer, PING).await;
        peer.write_all(data).await.unwrap();
    });
    assert_eq!(got, Err(Error::OutcomeUnknown));
    assert_eq!(command(&lane, "PING").await, Err(Error::NotDispatched));
}

sample!(eof_missing_crlf, truncated);
sample!(invalid_string, truncated);

#[tokio::test(start_paused = true)]
async fn large_line() {
    let data = input("large-line");
    // This input includes an integer frame after the 5,000-byte status.
    #[cfg(feature = "transport")]
    {
        let (lane, mut peer) = boundary::pair(data.len());
        for width in [data.len(), 7] {
            let got = peer
                .exchange(group(&lane, &["PING", "PING"]), 2, &data, &[width])
                .await;
            assert_eq!(got, [Simple(vec![b'a'; 5000]), Int(1)]);
        }
    }
    #[cfg(not(feature = "transport"))]
    invalid(&data).await;
}

#[tokio::test(start_paused = true)]
async fn pipeline() {
    let data = input("pipeline");
    // Submit the entire six-frame input in one write. A RESP3 map and
    // push precede its trailing integer. The mixed batch must fail as a
    // unit and that integer must never reach a subsequent caller.
    let (lane, mut peer) = boundary::pair(256);
    let batch = vec![args("PING"); 6];
    assert_eq!(
        peer.exchange(crate::pipeline(&lane, &batch), 6, &data, &[data.len()])
            .await,
        Err(Error::OutcomeUnknown)
    );
    assert_eq!(command(&lane, "PING").await, Err(Error::NotDispatched));

    // Also establish exactly which prefix survives if already delivered.
    let (supported, tail) = data.split_at(data.iter().position(|&b| b == b'%').unwrap());
    let (io, mut peer) = duplex(256);
    let lane = open(io);
    let (got, ()) = tokio::join!(group(&lane, &["PING"; 3]), async {
        receive(&mut peer, &PING.repeat(3)).await;
        peer.write_all(supported).await.unwrap();
    });
    assert_eq!(got, [ok(), bulk("foobar"), triple()]);
    assert_eq!(
        frame(&lane, &mut peer, tail, &[tail.len()]).await,
        Err(Error::OutcomeUnknown)
    );
    assert_eq!(command(&lane, "PING").await, Err(Error::NotDispatched));
}

sample!(attribute, invalid);
sample!(big_number, invalid);
sample!(blob_error, invalid);
sample!(boolean, invalid);
sample!(double, invalid);
sample!(double_special, invalid);
sample!(map, invalid);
sample!(nested, invalid);
sample!(null, invalid);
sample!(push_invalidate, invalid);
sample!(push_message, invalid);
sample!(set, invalid);
sample!(verbatim, invalid);
