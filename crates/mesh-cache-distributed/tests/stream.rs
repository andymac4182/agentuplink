use meshmallow_cache_distributed::{
    read::{ReadLimits, get_from_peers},
    stream::{Verifier, VerifyError, verify_to_stage},
};
use sha2::{Digest, Sha256};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, duplex},
    time::Instant,
};

struct Check(Sha256, [u8; 32]);

fn check(bytes: &[u8]) -> Check {
    Check(Sha256::new(), Sha256::digest(bytes).into())
}

impl Verifier for Check {
    fn update(&mut self, chunk: &[u8]) {
        assert!(chunk.len() <= 32 * 1024);
        self.0.update(chunk);
    }
    fn finish(self) -> bool {
        self.0.finalize()[..] == self.1
    }
}

fn cutoff() -> Instant {
    Instant::now() + Duration::from_secs(5)
}

#[tokio::test]
async fn verifies_across_chunk_boundaries_and_accepts_empty_objects() {
    for len in [0, 1, 32768, 2_000_001] {
        let data = vec![64; len];
        let stage = verify_to_stage(
            &data[..],
            Vec::new(),
            check(&data),
            len as u64,
            3_000_000,
            cutoff(),
        )
        .await
        .unwrap();
        assert_eq!(stage.bytes_written(), len as u64);
        assert_eq!(stage.into_inner(), data);
    }
}

#[tokio::test]
async fn rejects_all_length_mismatches_and_bad_content() {
    let attempt =
        |len, max| verify_to_stage(&b"abc"[..], Vec::new(), check(b"abd"), len, max, cutoff());
    assert!(matches!(attempt(3, 2).await, Err(VerifyError::TooLarge)));
    assert!(matches!(attempt(2, 3).await, Err(VerifyError::TooLarge)));
    assert!(matches!(attempt(4, 4).await, Err(VerifyError::Truncated)));
    assert!(matches!(attempt(3, 3).await, Err(VerifyError::Rejected)));
}

#[tokio::test(start_paused = true)]
async fn eof_probe_and_stalled_writer_share_the_deadline() {
    let (mut input, source) = duplex(10);
    input.write_all(b"abc").await.unwrap();
    let deadline = cutoff();
    let result = verify_to_stage(source, Vec::new(), check(b"abc"), 3, 3, deadline).await;
    assert!(matches!(result, Err(VerifyError::Deadline)));
    assert!(Instant::now() >= deadline);
    assert!(input.write_all(b"d").await.is_err());

    let (stage, mut receiver) = duplex(1);
    let result = verify_to_stage(&b"abc"[..], stage, check(b"abc"), 3, 3, cutoff()).await;
    assert!(matches!(result, Err(VerifyError::Deadline)));
    let mut received = Vec::new();
    receiver.read_to_end(&mut received).await.unwrap();
    assert_eq!(received, b"a");
}

#[tokio::test]
async fn cancelling_a_partial_transfer_closes_the_private_stage() {
    let (mut input, source) = duplex(10);
    let (stage, mut receiver) = duplex(10);
    let task = tokio::spawn(verify_to_stage(source, stage, check(b"ab"), 2, 2, cutoff()));
    input.write_all(b"a").await.unwrap();
    assert_eq!(receiver.read_u8().await.unwrap(), b'a');
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert_eq!(receiver.read(&mut [0]).await.unwrap(), 0);
    assert!(input.write_all(b"b").await.is_err());
}

#[tokio::test]
async fn peer_race_promotes_only_a_verified_stage() {
    let deadline = cutoff();
    let mut failed = 0;
    let winner = get_from_peers(
        [b"bad", b"yes"],
        ReadLimits {
            deadline,
            hedge_after: Duration::from_secs(1),
            max_attempts: 2,
        },
        |value| async move {
            verify_to_stage(&value[..], Vec::new(), check(b"yes"), 3, 3, deadline)
                .await
                .map(Some)
        },
        |_| true,
        |_| failed += 1,
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(failed, 1);
    assert_eq!(winner.into_inner(), b"yes");
}

#[tokio::test(start_paused = true)]
async fn the_winning_hedge_releases_the_stalled_reader_and_its_stage() {
    let (mut stalled, reader) = duplex(4);
    let (writer, mut private_stage) = duplex(4);
    stalled.write_all(b"y").await.unwrap();
    let (mut ready, fast_reader) = duplex(4);
    let (fast_writer, mut winning_stage) = duplex(4);
    ready.write_all(b"yes").await.unwrap();
    drop(ready);

    let deadline = cutoff();
    let winner = get_from_peers(
        [(reader, writer), (fast_reader, fast_writer)],
        ReadLimits {
            deadline,
            hedge_after: Duration::from_millis(5),
            max_attempts: 2,
        },
        |(source, stage)| async move {
            verify_to_stage(source, stage, check(b"yes"), 3, 3, deadline)
                .await
                .map(Some)
        },
        |_| true,
        |error| panic!("unexpected peer failure {error:?}"),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(winner.bytes_written(), 3);
    drop(winner);
    let mut output = Vec::new();
    winning_stage.read_to_end(&mut output).await.unwrap();
    assert_eq!(output, b"yes");
    let mut discarded = Vec::new();
    tokio::time::timeout_at(deadline, private_stage.read_to_end(&mut discarded))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(discarded, b"y");
    assert!(stalled.write_all(b"es").await.is_err());
}
