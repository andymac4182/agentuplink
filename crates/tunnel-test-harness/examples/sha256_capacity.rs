//! Small release-only comparison of the workspace's two SHA-256 backends.
//!
//! The input is synthetic and bounded to the sizes commonly carried by a
//! socket payload. This example performs no I/O beyond writing its metrics to
//! stdout; in particular, it does not open a socket or contact a service.
#![forbid(unsafe_code)]

use aws_lc_rs::digest::{SHA256, digest as aws_digest};
use sha2::{Digest as Sha2Digest, Sha256};
use std::{hint::black_box, time::Instant};

const PAYLOAD_SIZES: [usize; 2] = [16 * 1024, 64 * 1024];
const RUNS: usize = 7;
const BYTES_PER_RUN: usize = 64 * 1024 * 1024;

const EMPTY_SHA256: [u8; 32] = [
    0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
    0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
];
const ABC_SHA256: [u8; 32] = [
    0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
    0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
];

fn sha2_digest(input: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(black_box(input));
    let mut output = [0u8; 32];
    output.copy_from_slice(digest.as_ref());
    black_box(output)
}

fn aws_lc_rs_digest(input: &[u8]) -> [u8; 32] {
    let digest = aws_digest(&SHA256, black_box(input));
    let mut output = [0u8; 32];
    output.copy_from_slice(digest.as_ref());
    black_box(output)
}

fn validate_fixed_vectors() {
    let vectors = [
        ("empty", b"" as &[u8], EMPTY_SHA256),
        ("abc", b"abc" as &[u8], ABC_SHA256),
    ];

    for (name, input, expected) in vectors {
        let sha2 = sha2_digest(input);
        let aws_lc_rs = aws_lc_rs_digest(input);
        assert_eq!(sha2, expected, "sha2 fixed vector failed: {name}");
        assert_eq!(aws_lc_rs, expected, "aws-lc-rs fixed vector failed: {name}");
        assert_eq!(sha2, aws_lc_rs, "backend mismatch for fixed vector: {name}");
    }
}

fn synthetic_payload(size: usize) -> Vec<u8> {
    (0..size)
        .map(|offset| {
            let offset = offset as u8;
            offset.wrapping_mul(31).wrapping_add(offset.rotate_left(3))
        })
        .collect()
}

#[derive(Clone, Copy)]
struct Sample {
    elapsed_nanos: u128,
    digest: [u8; 32],
}

fn time_backend<F>(payload: &[u8], iterations: usize, digest: F) -> Sample
where
    F: Fn(&[u8]) -> [u8; 32],
{
    let start = Instant::now();
    let mut last_digest = [0u8; 32];
    for _ in 0..iterations {
        last_digest = digest(black_box(payload));
        black_box(last_digest);
    }
    Sample {
        elapsed_nanos: start.elapsed().as_nanos(),
        digest: black_box(last_digest),
    }
}

fn mib_per_second(bytes: usize, elapsed_nanos: u128) -> f64 {
    (bytes as f64 * 1_000_000_000.0) / (elapsed_nanos as f64 * 1024.0 * 1024.0)
}

fn median_rate(nanos: &[u128; RUNS]) -> f64 {
    let mut rates = nanos.map(|elapsed| mib_per_second(BYTES_PER_RUN, elapsed));
    rates.sort_by(|left, right| left.total_cmp(right));
    rates[RUNS / 2]
}

fn format_rates(nanos: &[u128; RUNS]) -> String {
    nanos
        .iter()
        .map(|&elapsed| format!("{:.2}", mib_per_second(BYTES_PER_RUN, elapsed)))
        .collect::<Vec<_>>()
        .join(",")
}

fn benchmark_payload(payload: &[u8]) -> ([u128; RUNS], [u128; RUNS], [u8; 32]) {
    assert!(!payload.is_empty() && BYTES_PER_RUN.is_multiple_of(payload.len()));
    let iterations = BYTES_PER_RUN / payload.len();
    let mut sha2_nanos = [0; RUNS];
    let mut aws_lc_rs_nanos = [0; RUNS];
    let mut expected_digest = None;

    for run in 0..RUNS {
        let (sha2, aws_lc_rs) = if run % 2 == 0 {
            let sha2 = time_backend(payload, iterations, sha2_digest);
            let aws_lc_rs = time_backend(payload, iterations, aws_lc_rs_digest);
            (sha2, aws_lc_rs)
        } else {
            let aws_lc_rs = time_backend(payload, iterations, aws_lc_rs_digest);
            let sha2 = time_backend(payload, iterations, sha2_digest);
            (sha2, aws_lc_rs)
        };
        assert_eq!(
            sha2.digest, aws_lc_rs.digest,
            "backend mismatch in timed run"
        );
        if let Some(expected) = expected_digest {
            assert_eq!(sha2.digest, expected, "digest changed between timed runs");
        } else {
            expected_digest = Some(sha2.digest);
        }
        sha2_nanos[run] = sha2.elapsed_nanos;
        aws_lc_rs_nanos[run] = aws_lc_rs.elapsed_nanos;
    }

    (
        sha2_nanos,
        aws_lc_rs_nanos,
        expected_digest.expect("at least one timed run"),
    )
}

fn main() {
    validate_fixed_vectors();
    println!(
        "sha256_capacity backends=sha2,aws-lc-rs payloads=16KiB,64KiB runs={RUNS} \
         bytes_per_backend_per_run={BYTES_PER_RUN} order=alternating network=disabled"
    );

    for size in PAYLOAD_SIZES {
        let payload = synthetic_payload(size);
        let iterations = BYTES_PER_RUN / size;
        let (sha2_nanos, aws_lc_rs_nanos, _) = benchmark_payload(&payload);
        let bytes_per_backend = BYTES_PER_RUN * RUNS;
        println!(
            "payload_bytes={size} iterations_per_run={iterations} total_bytes_per_backend={bytes_per_backend} \
             sha2_mean_mib_s={:.2} aws_lc_rs_mean_mib_s={:.2} sha2_median_mib_s={:.2} \
             aws_lc_rs_median_mib_s={:.2} sha2_run_mib_s=[{}] aws_lc_rs_run_mib_s=[{}] equal=true",
            mib_per_second(bytes_per_backend, sha2_nanos.iter().sum()),
            mib_per_second(bytes_per_backend, aws_lc_rs_nanos.iter().sum()),
            median_rate(&sha2_nanos),
            median_rate(&aws_lc_rs_nanos),
            format_rates(&sha2_nanos),
            format_rates(&aws_lc_rs_nanos),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::{
        PAYLOAD_SIZES, aws_lc_rs_digest, sha2_digest, synthetic_payload, validate_fixed_vectors,
    };

    #[test]
    fn fixed_vectors_match_both_backends() {
        validate_fixed_vectors();
    }

    #[test]
    fn bounded_payloads_match_both_backends() {
        for size in PAYLOAD_SIZES {
            let payload = synthetic_payload(size);
            assert_eq!(sha2_digest(&payload), aws_lc_rs_digest(&payload));
        }
    }
}
