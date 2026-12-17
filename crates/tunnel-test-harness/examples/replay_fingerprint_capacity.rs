//! Single-thread replay-fingerprint comparison. No network, files or credentials.
//!
//! Each measured block hashes a rotating synthetic input, one digest per frame.
//! Every algorithm visits each position in each half of the balanced schedule.
//! Save stdout as CSV. The median throughput table goes to stderr.

use aws_lc_rs::digest::{SHA256, SHA384, digest as aws_digest};
use sha2::{Digest, Sha256, Sha384};
use std::{hint::black_box, time::Instant};

const MIB: usize = 1 << 20;
const BUFFER: usize = 16 * MIB;
const SIZES: [usize; 4] = [256, 8192, 16384, 65536];
// Dispatch once per trial so an indirect call is never charged per frame.
type Trial = fn(&[u8], usize, usize) -> u128;
const ALGORITHMS: [(&str, Trial); 5] = [
    ("sha256-rustcrypto", |input, size, cycles| {
        measure(input, size, cycles, |m| <[u8; 32]>::from(Sha256::digest(m)))
    }),
    ("sha256-aws-lc", |input, size, cycles| {
        measure(input, size, cycles, |m| aws::<32>(m, &SHA256))
    }),
    ("blake3", |input, size, cycles| {
        measure(input, size, cycles, |m| *blake3::hash(m).as_bytes())
    }),
    ("sha384-aws-lc", |input, size, cycles| {
        measure(input, size, cycles, |m| aws::<48>(m, &SHA384))
    }),
    ("sha384-rustcrypto", |input, size, cycles| {
        measure(input, size, cycles, |m| <[u8; 48]>::from(Sha384::digest(m)))
    }),
];
const N: usize = ALGORITHMS.len();
const REPEATS: usize = 2 * N;

fn aws<const LEN: usize>(
    input: &[u8],
    algorithm: &'static aws_lc_rs::digest::Algorithm,
) -> [u8; LEN] {
    aws_digest(algorithm, input)
        .as_ref()
        .try_into()
        .expect("constant digest length")
}

fn from_hex<const LEN: usize>(hex: &str) -> [u8; LEN] {
    assert_eq!(hex.len(), 2 * LEN);
    std::array::from_fn(|index| {
        u8::from_str_radix(&hex[2 * index..2 * index + 2], 16).expect("valid test vector")
    })
}

fn verify_known_answers() {
    for (name, message, expected256, expected384, expected_blake) in [
        (
            "empty",
            b"".as_slice(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b",
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
        ),
        (
            "abc",
            b"abc".as_slice(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7",
            "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85",
        ),
    ] {
        assert_eq!(
            <[u8; 32]>::from(Sha256::digest(message)),
            from_hex(expected256),
            "sha256-rustcrypto fixed vector failed: {name}"
        );
        assert_eq!(
            <[u8; 48]>::from(Sha384::digest(message)),
            from_hex(expected384),
            "sha384-rustcrypto fixed vector failed: {name}"
        );
        assert_eq!(
            *blake3::hash(message).as_bytes(),
            from_hex(expected_blake),
            "blake3 fixed vector failed: {name}"
        );
        validate_agreement(message);
    }
}

fn validate_agreement(message: &[u8]) {
    assert_eq!(
        aws::<32>(message, &SHA256),
        <[u8; 32]>::from(Sha256::digest(message))
    );
    assert_eq!(
        aws::<48>(message, &SHA384),
        <[u8; 48]>::from(Sha384::digest(message))
    );
    let mut incremental = blake3::Hasher::new();
    for chunk in message.chunks(997) {
        incremental.update(chunk);
    }
    assert_eq!(incremental.finalize(), blake3::hash(message));
}

fn synthetic_input() -> Vec<u8> {
    let mut word = 0xd5427d74u32;
    (0..BUFFER)
        .map(|_| {
            word ^= word << 13;
            word ^= word >> 17;
            word ^= word << 5;
            (word >> 17) as u8
        })
        .collect()
}

fn scheduled_algorithm(round: usize, position: usize) -> usize {
    assert!(round < REPEATS && position < N);
    let offset = if round < N {
        position
    } else {
        N - 1 - position
    };
    (round + offset) % N
}

fn measure<T>(input: &[u8], size: usize, cycles: usize, digest: impl Fn(&[u8]) -> T) -> u128 {
    let start = Instant::now();
    for _ in 0..cycles {
        for chunk in input.chunks_exact(size) {
            black_box(digest(black_box(chunk)));
        }
    }
    start.elapsed().as_nanos()
}

fn median(mut values: [f64; REPEATS]) -> f64 {
    values.sort_unstable_by(f64::total_cmp);
    (values[REPEATS / 2 - 1] + values[REPEATS / 2]) / 2.0
}

fn main() {
    verify_known_answers();

    let input = synthetic_input();
    println!("frame_bytes,algorithm,round,position,total_bytes,elapsed_ns,mib_s,ns_per_frame");
    eprintln!("\n### Replay fingerprints on one thread\n");
    eprintln!(
        "Median of {REPEATS} timed runs per algorithm, one digest per frame. Excludes TLS and I/O.\n"
    );
    eprintln!("| Frame bytes | Implementation | MiB/s |");
    eprintln!("| ---: | --- | ---: |");
    for size in SIZES {
        assert!(size > 0 && BUFFER.is_multiple_of(size));
        for message in input.chunks_exact(size).take(8) {
            validate_agreement(message);
        }
        for (_, trial) in ALGORITHMS {
            trial(&input, size, 1);
        }
        let mut rates = [[0.0; N]; REPEATS];
        let cycles = if size == 256 { 2 } else { 4 };
        let total = cycles * BUFFER;
        for (round, row) in rates.iter_mut().enumerate() {
            for position in 0..N {
                let algorithm = scheduled_algorithm(round, position);
                let (name, trial) = ALGORITHMS[algorithm];
                let elapsed_ns = trial(&input, size, cycles);
                let mib_s = (total / MIB) as f64 * 1e9 / elapsed_ns as f64;
                row[algorithm] = mib_s;
                let ns_per_frame = elapsed_ns as f64 / (total / size) as f64;
                println!(
                    "{size},{name},{round},{position},{total},{elapsed_ns},{mib_s:.3},{ns_per_frame:.3}"
                );
            }
        }
        for (column, (name, _)) in ALGORITHMS.iter().enumerate() {
            eprintln!(
                "| {size} | {name} | {:.1} |",
                median(rates.map(|row| row[column]))
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn median_uses_both_middle_rates() {
        assert_eq!(median([4., 8., 5., 2., 1., 7., 3., 6., 9., 100.]), 5.5);
    }

    #[test]
    fn known_answers_and_multichunk_payloads_match() {
        verify_known_answers();
        let input = synthetic_input();
        for length in SIZES {
            assert!(length > 0 && BUFFER.is_multiple_of(length));
            validate_agreement(&input[..length]);
        }
    }

    #[test]
    fn each_round_uses_every_algorithm_and_each_half_balances_positions() {
        for first in [0, N] {
            let mut counts = [[0; N]; N];
            for round in first..first + N {
                let mut per_round = [0; N];
                for (position, at_position) in counts.iter_mut().enumerate() {
                    let algorithm = scheduled_algorithm(round, position);
                    per_round[algorithm] += 1;
                    at_position[algorithm] += 1;
                }
                assert_eq!(per_round, [1; N]);
            }
            assert_eq!(counts, [[1; N]; N]);
        }
    }
}
