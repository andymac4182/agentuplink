//! The two assertion-bearing Criterion paths have useful correctness
//! invariants. Do not measure or compare wall time or allocation counts.
use super::*;

#[tokio::test(start_paused = true)]
async fn heterogeneous() {
    for size in [16, 256, 4096] {
        let expected = Array(vec![
            ok(),
            Simple(b"sample text".to_vec()),
            Array(vec![]),
            Bulk(None),
            bulk(vec![0x8f; size]),
            Int(9_000_000_001),
        ]);
        let mut encoded = Vec::new();
        encode(&expected, &mut encoded);
        valid(&encoded, expected).await;
    }
}

async fn drain(lane: &Lane, peer: &mut DuplexStream, replies: &[Value]) {
    let mut wire = Vec::new();
    for reply in replies {
        encode(reply, &mut wire);
    }
    let operations = vec![args("PING"); replies.len()];
    let request = PING.repeat(replies.len());
    for width in [wire.len(), 4093] {
        let (answers, ()) = timeout(Duration::from_millis(100), async {
            tokio::join!(pipeline(lane, &operations), async {
                receive(peer, &request).await;
                for chunk in wire.chunks(width) {
                    peer.write_all(chunk).await.unwrap();
                    tokio::task::yield_now().await;
                }
            })
        })
        .await
        .unwrap();
        let answers = answers.unwrap();
        assert_eq!(answers.len(), replies.len());
        for (index, (actual, want)) in answers.iter().zip(replies).enumerate() {
            assert!(actual == want, "wrong response at index {index}");
        }
        // Check for leftover bytes on the same stream using a distinct marker.
        assert_eq!(frame(lane, peer, b":-27\r\n", &[1]).await, Ok(Int(-27)));
    }
}

#[tokio::test(start_paused = true)]
async fn reuse() {
    let (io, mut peer) = duplex(32 * 1024);
    #[cfg(feature = "transport")]
    let lane = open(io);
    #[cfg(not(feature = "transport"))]
    let lane = fixture::Session::with_config(
        io,
        fixture::Config {
            batch_commands: 1000,
            ..Default::default()
        },
    )
    .unwrap()
    .into_lane()
    .unwrap();

    for value in [
        ok(),
        Int(1),
        bulk([0; 20]),
        Array(vec![Int(1), Int(-1), Int(2)]),
    ] {
        drain(&lane, &mut peer, &[value]).await;
    }
    for depth in [1, 3, 10] {
        let value = (0..depth).fold(Int(1), |v, _| Array(vec![v]));
        drain(&lane, &mut peer, &[value]).await;
    }
    for depth in [50, 90] {
        let mut data = b"*1\r\n".repeat(depth);
        data.extend(b":7\r\n");
        invalid(&data).await;
    }
    let many = (0..5000).map(|i| bulk(format!("record:{i:07}"))).collect();
    drain(&lane, &mut peer, &[Array(many)]).await;
    drain(&lane, &mut peer, &[bulk(vec![b'x'; 1024 * 1024])]).await;
    drain(&lane, &mut peer, &vec![ok(); 1000]).await;
    drain(&lane, &mut peer, &vec![bulk([0x1f; 20]); 1000]).await;
    for width in [8, 128, 512, 1024, 2048] {
        let fields: Vec<_> = (0..500)
            .map(|i| {
                let mut data = vec![b'x'; width];
                data[..4].copy_from_slice(&u32::to_be_bytes(i));
                bulk(data)
            })
            .collect();
        drain(&lane, &mut peer, &fields).await;
        drain(&lane, &mut peer, &[Array(fields)]).await;
    }
}
