//! Direct calls to the public redis-twin wire API. No runtime or sockets.
use crate::meter::{Limit, Report, Start};
use bytes::BytesMut;
use redis_twin::{
    Value,
    wire::{self, Decoder, Frame},
};
use std::{hint::black_box, io::Write};

fn bulk(out: &mut Vec<u8>, data: &[u8]) {
    write!(out, "${}\r\n", data.len()).unwrap();
    out.extend_from_slice(data);
    out.extend_from_slice(b"\r\n");
}

fn header(size: usize) -> Vec<u8> {
    format!("*{size}\r\n").into_bytes()
}

fn encode(report: &mut Report, size: usize) {
    let mut args = vec![b"MGET".to_vec()];
    args.extend((0..size).map(|i| format!("bench:owner:{i:020}").into_bytes()));
    let mut expected = header(args.len());
    for arg in &args {
        bulk(&mut expected, arg);
    }
    let bytes = expected.len();
    let mut warm = Vec::with_capacity(bytes);
    assert_eq!(wire::packed_len(&args).unwrap(), bytes);
    wire::pack(&args, &mut warm);
    assert_eq!(warm, expected);
    let n = (32_768 / size).max(128);
    let k = size as u64;
    let mut run = |case, limit, action: &mut dyn FnMut()| {
        report.row("twin", case, size, "request", n, Some(limit), || {
            let begin = Start::now();
            for _ in 0..n {
                action();
            }
            begin.finish()
        });
    };
    run("wire_size", Limit(0, 0, 0, 0, 100 + 20 * k), &mut || {
        black_box(wire::packed_len(black_box(&args)).unwrap());
    });
    run("pack_reuse", Limit(0, 0, 0, 0, 200 + 95 * k), &mut || {
        warm.clear();
        wire::pack(black_box(&args), &mut warm);
        black_box(&warm);
    });
    run(
        "pack_owned",
        Limit(1, 0, bytes as u64, 0, 850 + 115 * k),
        &mut || {
            let args = black_box(&args);
            let mut out = Vec::with_capacity(wire::packed_len(args).unwrap());
            wire::pack(args, &mut out);
            drop(black_box(out));
        },
    );
}

// Exercise the array iterators, including every child in a nested renewal.
fn visit(value: Frame<'_>) -> usize {
    match value {
        Frame::Bulk(Some(b)) | Frame::Simple(b) => black_box(b).len(),
        Frame::Bulk(None) => 1,
        Frame::Array(children) => children.map(visit).sum(),
        _ => panic!("unexpected response type"),
    }
}

fn decode(report: &mut Report, shape: &str, size: usize) {
    let mut wire = header(size);
    let mut values = Vec::with_capacity(size);
    let mut payloads = 0u64;
    let mut nested = 0u64;
    let mut bytes = 0u64;
    for j in 0..size {
        let data = match shape {
            "mget" => Some(vec![j as u8; 256]),
            "nil" => None,
            "directory" if j % 2 == 1 || j + 2 == size => {
                Some(format!("peer-{:04}", j / 2).into_bytes())
            }
            "directory" => None,
            "renew" => Some(b"ok".to_vec()),
            _ => unreachable!(),
        };
        let is_row = shape == "renew";
        if is_row {
            nested += 1;
            wire.extend_from_slice(b"*1\r\n");
        }
        if let Some(data) = &data {
            payloads += 1;
            bytes += data.len() as u64;
            bulk(&mut wire, data);
        } else {
            wire.extend_from_slice(b"$-1\r\n");
        }
        let value = Value::Bulk(data);
        values.push(if is_row {
            Value::Array(vec![value])
        } else {
            value
        });
    }
    let expected = Value::Array(values);
    let mut decoder = Decoder::default();
    let (first, used) = decoder.decode_ref(&wire).unwrap().unwrap();
    assert_eq!(used, wire.len());
    assert_eq!(first.into_owned(), expected);
    assert_eq!(visit(first), bytes as usize + size - payloads as usize);
    let mut split = BytesMut::with_capacity(wire.len());
    for part in wire.chunks(17) {
        split.extend_from_slice(part);
        let complete = split.len() == wire.len();
        let got = decoder.decode(&mut split).unwrap();
        assert_eq!(got.as_ref(), complete.then_some(&expected));
    }
    assert!(split.is_empty());
    let n = (8192 / size).max(64);
    let k = size as u64;
    let (scan, owned) = match shape {
        "mget" => (340 + 260 * k, 1100 + 850 * k),
        "nil" => (300 + 200 * k, 1050 + 225 * k),
        "directory" => (400 + 220 * k, 1500 + 490 * k),
        "renew" => (440 + 700 * k, 1300 + 1650 * k),
        _ => unreachable!(),
    };
    report.row(
        "twin",
        &format!("borrow_{shape}"),
        size,
        "reply",
        n,
        Some(Limit(0, 0, 0, 0, scan)),
        || {
            let begin = Start::now();
            for _ in 0..n {
                let (value, consumed) = decoder.decode_ref(black_box(&wire)).unwrap().unwrap();
                black_box((visit(value), consumed));
            }
            begin.finish()
        },
    );
    // One exact array allocation per level and one vector per nonempty bulk.
    let calls = 1 + nested + payloads;
    let heap = bytes + (k + nested) * std::mem::size_of::<Value>() as u64;
    report.row(
        "twin",
        &format!("owned_{shape}"),
        size,
        "reply",
        n,
        Some(Limit(calls, 0, heap, 0, owned)),
        || {
            let mut src = BytesMut::from(wire.repeat(n).as_slice());
            let begin = Start::now();
            for _ in 0..n {
                drop(black_box(
                    decoder.decode(black_box(&mut src)).unwrap().unwrap(),
                ));
            }
            let sample = begin.finish();
            assert!(src.is_empty());
            sample
        },
    );
    if shape == "renew" || shape == "directory" {
        let fragments = wire.len().div_ceil(17) as u64;
        report.row(
            "twin",
            &format!("split17_{shape}"),
            size,
            "reply",
            n,
            Some(Limit(0, 0, 0, 0, scan + 160 * fragments)),
            || {
                let begin = Start::now();
                for _ in 0..n {
                    for part in 1..fragments as usize {
                        let partial = black_box(&wire[..part * 17]);
                        assert!(decoder.decode_ref(partial).unwrap().is_none());
                    }
                    let (value, consumed) = decoder.decode_ref(black_box(&wire)).unwrap().unwrap();
                    black_box((visit(value), consumed));
                }
                begin.finish()
            },
        );
    }
}

// A fully valid near-limit reply. Repeatedly finding the end of the same
// subtree on descent would turn two MiB of input into many more bytes read.
fn deep(report: &mut Report) {
    const DEPTH: usize = 24;
    const ROWS: usize = 500;
    const LENGTH: usize = 4096;
    let mut wire = b"*1\r\n".repeat(DEPTH - 1);
    wire.extend_from_slice(&header(ROWS));
    let mut items = Vec::with_capacity(ROWS);
    for i in 0..ROWS {
        let data = vec![b'a' + (i % 26) as u8; LENGTH];
        wire.push(b'+');
        wire.extend_from_slice(&data);
        wire.extend_from_slice(b"\r\n");
        items.push(Value::Simple(data));
    }
    let mut expected = Value::Array(items);
    for _ in 1..DEPTH {
        expected = Value::Array(vec![expected]);
    }
    assert_eq!(wire.len(), 2_049_598);
    let mut decoder = Decoder::default();
    let (frame, count) = decoder.decode_ref(&wire).unwrap().unwrap();
    assert_eq!(count, wire.len());
    assert_eq!(visit(frame), ROWS * LENGTH);
    assert_eq!(frame.into_owned(), expected);
    let n = 3;
    report.row(
        "twin",
        "borrow_deep",
        DEPTH,
        "reply",
        n,
        Some(Limit(0, 0, 0, 0, 48_000_000)),
        || {
            let start = Start::now();
            for _ in 0..n {
                let (value, used) = decoder.decode_ref(black_box(&wire)).unwrap().unwrap();
                black_box((visit(value), used));
            }
            start.finish()
        },
    );
    let bytes = ROWS * LENGTH + (ROWS + DEPTH - 1) * std::mem::size_of::<Value>();
    let limit = Limit((ROWS + DEPTH) as u64, 0, bytes as u64, 0, 52_000_000);
    report.row("twin", "owned_deep", DEPTH, "reply", n, Some(limit), || {
        let mut src = BytesMut::from(wire.repeat(n).as_slice());
        let start = Start::now();
        for _ in 0..n {
            drop(black_box(
                decoder.decode(black_box(&mut src)).unwrap().unwrap(),
            ));
        }
        let sample = start.finish();
        assert!(src.is_empty());
        sample
    });
}

// Optional allocation-only check. Keep byte verification and buffer
// creation outside the measured window. Existing rows stay unchanged.
#[cfg(not(feature = "cpu"))]
fn binary_pack_reuse(report: &mut Report) {
    let get: &[&[u8]] = &[b"GET", b"\0\xff\r\n"];
    let mget: &[&[u8]] = &[b"MGET", b"", b"a\r\n\xff", b"0123456789"];
    let expected = b"*2\r\n$3\r\nGET\r\n$4\r\n\0\xff\r\n\r\n*4\r\n$4\r\nMGET\r\n$0\r\n\r\n$4\r\na\r\n\xff\r\n$10\r\n0123456789\r\n";
    let mut reusable = Vec::with_capacity(expected.len());
    let rows = 8192;
    report.row(
        "twin",
        "binary_pack_reuse",
        2,
        "pair",
        rows,
        Some(Limit(0, 0, 0, 0, 0)),
        || {
            let start = Start::now();
            for _ in 0..rows {
                reusable.clear();
                for args in [black_box(get), black_box(mget)] {
                    black_box(wire::packed_len(args).unwrap());
                    wire::pack(args, &mut reusable);
                }
                black_box(&reusable);
            }
            let sample = start.finish();
            assert_eq!(reusable.as_slice(), expected);
            sample
        },
    );
}

pub fn run(report: &mut Report) {
    #[cfg(not(feature = "cpu"))]
    binary_pack_reuse(report);
    for size in [1, 8, 32, 64, 257] {
        encode(report, size);
        decode(report, "mget", size);
        decode(report, "nil", size);
    }
    decode(report, "renew", 32);
    for size in [32, 514] {
        decode(report, "directory", size);
    }
    deep(report);
}
