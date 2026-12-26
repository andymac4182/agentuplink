use super::*;
use std::io::Write;

// Independent specification encoder: formatted decimal, recursive tree,
// no shared wire helpers. Use it for both commands and arbitrary replies.
fn reference(value: &Value, out: &mut Vec<u8>) {
    match value {
        Value::Simple(text) => {
            out.push(b'+');
            out.extend(text);
            out.extend(b"\r\n");
        }
        Value::Integer(n) => write!(out, ":{n}\r\n").unwrap(),
        Value::Bulk(None) => out.extend(b"$-1\r\n"),
        Value::NullArray => out.extend(b"*-1\r\n"),
        Value::Bulk(Some(data)) => {
            write!(out, "${}\r\n", data.len()).unwrap();
            out.extend(data);
            out.extend(b"\r\n");
        }
        Value::Array(values) => {
            write!(out, "*{}\r\n", values.len()).unwrap();
            for value in values {
                reference(value, out);
            }
        }
        Value::Rejected(code) => write!(out, "-{code} more details\r\n").unwrap(),
    }
}

#[test]
fn packing_matches_reference_without_growing_a_reserved_output() {
    let sizes = [0, 1, 9, 10, 99, 100, 999, 1000, 9999, 10_000, 100_001];
    let fields: Vec<_> = sizes.into_iter().map(|n| vec![0xff; n]).collect();
    let mut groups: Vec<Vec<&[u8]>> = vec![
        vec![b"SET", b"k\0\xff", b"\r\n$0\r\n"],
        fields.iter().map(Vec::as_slice).collect(),
    ];
    for n in sizes[..8].iter().copied().skip(1) {
        groups.push(vec![b"v"; n]);
    }
    let mut expected = Vec::new();
    let mut total = 0;
    for args in &groups {
        let tree = Value::Array(args.iter().map(|v| Value::Bulk(Some(v.to_vec()))).collect());
        reference(&tree, &mut expected);
        total += packed_len(args).unwrap();
        assert_eq!(expected.len(), total);
    }
    let mut out = Vec::with_capacity(total);
    let allocation = out.as_ptr();
    for args in &groups {
        pack(args, &mut out);
    }
    assert_eq!(out, expected);
    assert_eq!(out.as_ptr(), allocation);
    assert_eq!(packed_len::<&[u8]>(&[]), Err(Error::NotDispatched));
}

#[test]
fn short_commands_and_many_key_lengths_match_reference_and_limits() {
    let mut cases = vec![];
    for verb in [b"GET".as_slice(), b"TTL", b"a\0\xff", b"PING", b""] {
        for key in [0, 1, 9, 10, 42, 99, 100, 1234] {
            cases.push(vec![verb.to_vec(), vec![0xff; key]]);
        }
    }
    cases.push(vec![
        b"EVALSHA".to_vec(),
        vec![b'a'; 40],
        b"3".to_vec(),
        b"namespace:first".to_vec(),
        b"namespace:second".to_vec(),
        b"namespace:third".to_vec(),
    ]);
    let mut many = vec![b"MGET".to_vec()];
    many.extend((0..128).map(|n| vec![n as u8; 10 + n % 90]));
    cases.push(many);
    let mut expected = Vec::new();
    let mut out = Vec::new();
    for args in cases {
        let before = expected.len();
        reference(
            &Value::Array(
                args.iter()
                    .cloned()
                    .map(|arg| Value::Bulk(Some(arg)))
                    .collect(),
            ),
            &mut expected,
        );
        let size = expected.len() - before;
        let mut limits = Limits {
            request: size,
            ..Limits::default()
        };
        assert_eq!(packed_len_with(&args, limits), Ok(size));
        limits.request -= 1;
        assert_eq!(packed_len_with(&args, limits), Err(Error::NotDispatched));
        pack(&args, &mut out);
        assert_eq!(out, expected);
    }
}

#[test]
fn arbitrary_splits_coalescing_and_nested_shapes_match_the_source_tree() {
    let tree = Value::Array(vec![
        Value::Bulk(Some(vec![0, b'\r', b'\n', 0xff, b'*'])),
        Value::Bulk(None),
        Value::NullArray,
        Value::Array(vec![]),
        Value::Array(vec![
            Value::Array(vec![Value::Rejected("WRONGTYPE".into())]),
            Value::Bulk(Some(vec![])),
            Value::Integer(i64::MIN),
        ]),
        Value::Simple(b"OK".to_vec()),
        Value::Integer(i64::MAX),
    ]);
    let mut bytes = Vec::new();
    reference(&tree, &mut bytes);
    let mut parser = Decoder::default();
    for split in 0..bytes.len() {
        let mut src = BytesMut::from(&bytes[..split]);
        assert_eq!(parser.decode(&mut src), Ok(None));
        assert_eq!(&src[..], &bytes[..split]);
        src.extend_from_slice(&bytes[split..]);
        src.extend_from_slice(b"-ERR detail\r\n:+42\r\n");
        let (frame, len) = parser.decode_ref(&src).unwrap().unwrap();
        assert_eq!(len, bytes.len());
        assert_eq!(frame.into_owned(), tree);
        // The borrowed path leaves the frame for the caller to consume.
        assert_eq!(parser.decode(&mut src).unwrap().unwrap(), tree);
        assert_eq!(
            parser.decode(&mut src).unwrap(),
            Some(Value::Rejected("ERR".into()))
        );
        assert_eq!(parser.decode(&mut src), Ok(Some(Value::Integer(42))));
        assert!(src.is_empty());
    }
}

#[test]
fn limits_and_malformed_frames_never_consume_the_next_reply() {
    let bad: &[&[u8]] = &[
        b"?bad\r\n",
        b"+x\n",
        b"+a\rb",
        b":\r\n",
        b":--1\r\n",
        b":9223372036854775808\r\n",
        b":-9223372036854775809\r\n",
        b"$18446744073709551616\r\n",
        b"$-2\r\n",
        b"$+1\r\n",
        b"$3\r\nabcxx",
        b"*18446744073709551615\r\n",
        b"*-2\r\n",
        b"*2\r\n+OK\r\n?\r\n",
        b"$2097152\r\n",
        b"*8193\r\n",
    ];
    for &invalid in bad {
        let mut src = BytesMut::from(invalid);
        src.extend_from_slice(b"+OK\r\n");
        let before = src.clone();
        assert_eq!(
            Decoder::default().decode(&mut src),
            Err(Error::OutcomeUnknown),
            "bad input {invalid:?}"
        );
        assert_eq!(src, before);
    }
    let limits = Limits {
        line: 3,
        frame: 16,
        bulk: 3,
        items: 2,
        depth: 2,
        ..Limits::default()
    };
    let mut valid = Decoder::new(limits);
    let mut src = BytesMut::from(&b"*1\r\n*1\r\n$2\r\nok\r\n+abc\r\n$3\r\nxyz\r\n"[..]);
    assert_eq!(valid.decode_ref(&src).unwrap().unwrap().1, limits.frame);
    src.advance(limits.frame);
    assert_eq!(
        valid.decode(&mut src),
        Ok(Some(Value::Simple(b"abc".to_vec())))
    );
    assert_eq!(
        valid.decode(&mut src),
        Ok(Some(Value::Bulk(Some(b"xyz".to_vec()))))
    );
    assert!(src.is_empty());
    for &bad in [
        b"+abcd".as_slice(),
        b"$4\r\n",
        b"*1\r\n*2\r\n",
        b"*1\r\n*1\r\n$3\r\n",
    ]
    .iter()
    {
        assert_eq!(
            Decoder::new(limits).decode_ref(bad),
            Err(Error::OutcomeUnknown)
        );
    }
}

#[test]
fn depth_and_total_items_have_independent_bounds() {
    let limits = Limits::default();
    for count in [1, limits.depth, limits.depth + 1, STACK, STACK + 1] {
        let input = format!("{}:1\r\n", "*1\r\n".repeat(count));
        let mut decoder = Decoder::new(Limits {
            depth: STACK,
            ..limits
        });
        assert_eq!(decoder.decode_ref(input.as_bytes()).is_ok(), count <= STACK);
        let result = Decoder::default().decode_ref(input.as_bytes());
        assert_eq!(result.is_ok(), count <= limits.depth);
    }
    let mut decoder = Decoder::new(Limits { items: 4, ..limits });
    assert!(
        decoder
            .decode_ref(b"*2\r\n*1\r\n:1\r\n*1\r\n:2\r\n")
            .unwrap()
            .is_some()
    );
    assert_eq!(
        decoder.decode_ref(b"*2\r\n*1\r\n:1\r\n*2\r\n"),
        Err(Error::OutcomeUnknown)
    );
}

#[test]
fn mount_sized_commands_and_reply_ceilings_are_configurable() {
    let limits = Limits {
        request: 2_392_081,
        frame: 16 << 20,
        bulk: 16 << 20,
        ..Limits::default()
    };
    // 4 bytes for *1, 10 for the bulk header, 2 for the trailer.
    let data = vec![0; limits.request - 16];
    assert_eq!(packed_len(&[&data]), Err(Error::NotDispatched));
    assert_eq!(packed_len_with(&[&data], limits), Ok(limits.request));
    let smaller = Limits {
        request: limits.request - 1,
        ..limits
    };
    assert_eq!(
        packed_len_with(&[&data], smaller),
        Err(Error::NotDispatched)
    );

    // Reject an oversize declared bulk while only its header is buffered.
    let mut decoder = Decoder::new(limits);
    assert_eq!(
        decoder.decode_ref(b"$16777204\r\n"),
        Err(Error::OutcomeUnknown)
    );
    let mut decoder = Decoder::new(limits);
    let mut bytes = Vec::from(&b"$16777203\r\n"[..]);
    assert_eq!(decoder.decode_ref(&bytes), Ok(None));
    bytes.resize(limits.frame - 2, 0xff);
    bytes.extend(b"\r\n");
    let Some((Frame::Bulk(Some(data)), consumed)) = decoder.decode_ref(&bytes).unwrap() else {
        panic!("missing large reply")
    };
    assert_eq!(consumed, limits.frame);
    assert_eq!(data.as_ptr(), bytes[11..].as_ptr());
    assert_eq!(data.len(), 16_777_203);
}

#[test]
fn fragmented_mget_and_renewal_iterate_the_original_bytes() {
    const PEERS: usize = 257;
    let mut bytes = format!("*{}\r\n", 2 * PEERS).into_bytes();
    for _ in 0..PEERS {
        bytes.extend(b"$-1\r\n$3\r\na\0b\r\n");
    }
    bytes.extend(b"*3\r\n:0\r\n:1\r\n:-1\r\n");
    let mut decoder = Decoder::default();
    let mut consumed = 0;
    for end in 0..bytes.len() {
        let Some((Frame::Array(mut entries), size)) = decoder.decode_ref(&bytes[..end]).unwrap()
        else {
            continue;
        };
        assert_eq!(entries.len(), 2 * PEERS);
        for _ in 0..PEERS {
            assert_eq!(entries.next(), Some(Frame::Bulk(None)));
            let Some(Frame::Bulk(Some(lease))) = entries.next() else {
                panic!("lost lease")
            };
            assert_eq!(lease, b"a\0b");
            assert!(bytes.as_ptr_range().contains(&lease.as_ptr()));
        }
        assert_eq!(entries.next(), None);
        consumed = size;
        break;
    }
    let Some((Frame::Array(items), _)) = decoder.decode_ref(&bytes[consumed..]).unwrap() else {
        panic!("lost renewal")
    };
    assert!(items.eq([Frame::Integer(0), Frame::Integer(1), Frame::Integer(-1)]));
}

#[test]
fn a_completed_mixed_bulk_ends_exactly_its_ancestors() {
    for len in [0, 9, 10, 999, 1000, 4096] {
        let mut wire = format!("*2\r\n:7\r\n*1\r\n*1\r\n${len}\r\n").into_bytes();
        let start = wire.len();
        wire.resize(start + len, b'\n');
        wire.extend_from_slice(b"\r\n");
        let end = wire.len();
        wire.extend_from_slice(b":11\r\n");
        let mut decoder = Decoder::default();
        assert_eq!(decoder.decode_ref(&wire[..start]), Ok(None));
        assert_eq!(decoder.bulk_end, end);
        assert_eq!(decoder.decode_ref(&wire[..end - 1]), Ok(None));
        let (frame, used) = decoder.decode_ref(&wire).unwrap().unwrap();
        assert_eq!(used, end);
        assert_eq!(
            frame.into_owned(),
            Value::Array(vec![
                Value::Integer(7),
                Value::Array(vec![Value::Array(vec![Value::Bulk(Some(vec![
                    b'\n';
                    len
                ]))])])
            ])
        );
        assert_eq!(
            decoder.decode_ref(&wire[used..]),
            Ok(Some((Frame::Integer(11), 5)))
        );
        for bad in [end - 2, end - 1] {
            let mut invalid = wire.clone();
            invalid[bad] = b'?';
            let mut decoder = Decoder::default();
            assert_eq!(decoder.decode_ref(&invalid[..start]), Ok(None));
            assert_eq!(decoder.decode_ref(&invalid), Err(Error::OutcomeUnknown));
        }
    }
}

#[test]
fn unfinished_lines_and_bulk_data_resume_where_they_stopped() {
    let mut src = vec![b'+'; 4097];
    src.extend(b"\r\n");
    let mut decoder = Decoder::default();
    for end in 1..4097 {
        assert_eq!(decoder.decode_ref(&src[..end]), Ok(None));
        assert_eq!(decoder.search, end);
    }
    assert_eq!(decoder.decode_ref(&src).unwrap().unwrap().1, src.len());
    let mut src = b"$65536\r\n".to_vec();
    src.resize(src.len() + 65_536, b'\n');
    src.extend(b"\r\n");
    for end in 8..src.len() {
        assert_eq!(decoder.decode_ref(&src[..end]), Ok(None));
        assert_eq!(decoder.bulk_end, src.len());
    }
    assert_eq!(decoder.decode_ref(&src).unwrap().unwrap().1, src.len());
}

// Count cursor advances on this test thread so repeated subtree walks cannot
// hide behind correct output or a noisy timing threshold.
thread_local! {
    pub(super) static ATOM_VISITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[test]
fn owned_arrays_visit_each_descendant_once_at_full_depth() {
    const ROWS: usize = 257;
    let mut tree = Value::Array(
        (0..ROWS)
            .map(|i| {
                Value::Array(vec![
                    Value::Integer(i as i64),
                    Value::Array(vec![Value::Integer(-(i as i64)), Value::Bulk(None)]),
                    Value::NullArray,
                    Value::Rejected("ERR".into()),
                ])
            })
            .collect(),
    );
    // Three array levels above the innermost integer, then 21 more. Each
    // descent has siblings on both sides so returning must resume exactly.
    for n in 0..21 {
        tree = Value::Array(vec![Value::Integer(n), tree, Value::Integer(-n)]);
    }
    let mut bytes = Vec::new();
    reference(&tree, &mut bytes);
    bytes.extend(b":42\r\n");
    let mut input = BytesMut::from(bytes.as_slice());
    let mut decoder = Decoder::default();
    ATOM_VISITS.set(0);
    assert_eq!(decoder.decode(&mut input), Ok(Some(tree)));
    assert_eq!(ATOM_VISITS.get(), ROWS * 7 + 21 * 3);
    assert_eq!(decoder.decode(&mut input), Ok(Some(Value::Integer(42))));
    assert!(input.is_empty());
}

#[test]
fn borrowed_final_children_reuse_the_parent_boundary() {
    let mut bytes = b"*2\r\n:7\r\n".repeat(23);
    bytes.extend(b"*2\r\n+OK\r\n$-1\r\n:42\r\n");
    let mut decoder = Decoder::default();
    let Some((Frame::Array(mut level), used)) = decoder.decode_ref(&bytes).unwrap() else {
        panic!("missing outer array")
    };
    ATOM_VISITS.set(0);
    for _ in 0..23 {
        assert_eq!(level.next(), Some(Frame::Integer(7)));
        let Some(Frame::Array(child)) = level.next() else {
            panic!("missing child")
        };
        assert_eq!(level.next(), None);
        level = child;
    }
    assert!(level.eq([Frame::Simple(b"OK"), Frame::Bulk(None)]));
    assert_eq!(ATOM_VISITS.get(), 48);
    assert_eq!(&bytes[used..], b":42\r\n");
}

#[test]
fn short_bulk_frames_match_reference_at_every_cut_and_decimal_boundary() {
    let mut parser = Decoder::default();
    for n in [0, 1, 9, 10, 99, 100, 256, 999, 1000] {
        let mut data = vec![0xff; n];
        if n >= 2 {
            data[..2].copy_from_slice(b"\r\n");
        }
        let expected = Value::Bulk(Some(data));
        let mut wire = Vec::new();
        reference(&expected, &mut wire);
        let consumed = wire.len();
        wire.extend(b":1\r\n");
        for cut in 0..consumed {
            assert_eq!(parser.decode_ref(&wire[..cut]), Ok(None));
            let (reply, used) = parser.decode_ref(&wire).unwrap().unwrap();
            assert_eq!(used, consumed);
            assert_eq!(reply.into_owned(), expected);
        }
        wire[consumed - 1] = b'!';
        assert_eq!(
            Decoder::default().decode_ref(&wire),
            Err(Error::OutcomeUnknown)
        );
    }
}

#[test]
fn compact_bulk_keeps_both_limits_and_array_sibling_boundaries() {
    let mut bytes = b"*3\r\n$-1\r\n$256\r\n".to_vec();
    bytes.extend([1; 256]);
    bytes.extend(b"\r\n$0\r\n\r\n+next\r\n");
    for limits in [
        Limits {
            line: 2,
            ..Limits::default()
        },
        Limits {
            bulk: 255,
            ..Limits::default()
        },
        Limits {
            frame: bytes.len() - 8,
            ..Limits::default()
        },
    ] {
        assert_eq!(
            Decoder::new(limits).decode_ref(&bytes),
            Err(Error::OutcomeUnknown)
        );
    }
    let mut parser = Decoder::default();
    let (frame, used) = parser.decode_ref(&bytes).unwrap().unwrap();
    assert_eq!(&bytes[used..], b"+next\r\n");
    let mut saved = Vec::new();
    let layout = Layout::save(frame, &mut saved);
    assert_eq!(
        layout.view(&saved).into_owned(),
        Value::Array(vec![
            Value::Bulk(None),
            Value::Bulk(Some(vec![1; 256])),
            Value::Bulk(Some(vec![]))
        ])
    );
}

#[test]
fn line_words_preserve_all_bytes_and_exact_delimiter_positions() {
    for at in 0..24 {
        for byte in 0..=255u8 {
            let mut data = [0xff; 27];
            data[at] = byte;
            let expected = if matches!(byte, b'\r' | b'\n') {
                at / 8 * 8
            } else {
                24
            };
            assert_eq!(skip_line_words(&data), expected);
        }
    }

    for count in 7..33 {
        let data: Vec<u8> = [0xff, 0x80, 0, 1, 0x8d, 0x8a, 12, 11]
            .into_iter()
            .cycle()
            .take(count)
            .collect();
        let expected = Value::Array(vec![Value::Simple(data), Value::Rejected("ERR".into())]);
        let mut wire = Vec::new();
        reference(&expected, &mut wire);
        let used = wire.len();
        wire.extend(b":1\r\n");
        let end = b"*2\r\n+".len() + count;
        let limits = Limits {
            line: count.max(b"ERR more details".len()),
            ..Limits::default()
        };
        let mut decoder = Decoder::new(limits);
        for split in 0..used {
            assert_eq!(decoder.decode_ref(&wire[..split]), Ok(None));
        }
        let (frame, size) = decoder.decode_ref(&wire).unwrap().unwrap();
        assert_eq!(size, used);
        assert_eq!(frame.into_owned(), expected);
        assert_eq!(
            decoder.decode_ref(&wire[used..]),
            Ok(Some((Frame::Integer(1), 4)))
        );

        let limited = Limits {
            line: count - 1,
            ..limits
        };
        assert_eq!(
            Decoder::new(limited).decode_ref(&wire[..end]),
            Err(Error::OutcomeUnknown)
        );
        for at in 0..count {
            let mut broken = wire.clone();
            broken[b"*2\r\n+".len() + at] = b'\n';
            assert_eq!(
                Decoder::new(limits).decode_ref(&broken),
                Err(Error::OutcomeUnknown)
            );
        }
        wire[end + 1] = b'!';
        assert_eq!(Decoder::new(limits).decode_ref(&wire[..=end]), Ok(None));
        assert_eq!(
            Decoder::new(limits).decode_ref(&wire),
            Err(Error::OutcomeUnknown)
        );
    }
}

#[test]
fn equal_bulk_views_survive_fragmentation_projection_and_handoff() {
    for (count, bytes) in [
        (3, Some(256)),
        (128, Some(256)),
        (16, None),
        (4, Some(0)),
        (7, Some(9)),
        (3, Some(99)),
        (2, Some(999)),
    ] {
        let tree = Value::Array(
            (0..count)
                .map(|i| Value::Bulk(bytes.map(|n| vec![i as u8; n])))
                .collect(),
        );
        let mut wire = Vec::new();
        reference(&tree, &mut wire);
        let size = wire.len();
        wire.extend(b":9\r\n");
        for step in [1, 17, 8192, wire.len()] {
            let mut decoder = Decoder::default();
            for end in (0..size).step_by(step) {
                assert_eq!(decoder.decode_ref(&wire[..end]), Ok(None));
            }
            let (frame, used) = decoder.decode_ref(&wire).unwrap().unwrap();
            assert_eq!(used, size);
            let Frame::Array(mut children) = frame else {
                panic!("expected array")
            };
            assert_ne!(children.layout.stride, 0);
            ATOM_VISITS.set(0);
            assert_eq!(frame.into_owned(), tree);
            let first = children.next().unwrap();
            assert_eq!(first.into_owned(), Value::Bulk(bytes.map(|n| vec![0; n])));
            assert_eq!(children.len(), count - 1);
            let mut save = Vec::new();
            let layout = Layout::save(Frame::Array(children), &mut save);
            let Frame::Array(rest) = layout.view(&save) else {
                panic!("lost array")
            };
            assert!(rest.eq(children));
            assert_eq!(ATOM_VISITS.get(), 0);
            assert_eq!(
                decoder.decode_ref(&wire[used..]),
                Ok(Some((Frame::Integer(9), 4)))
            );
        }
    }
}

#[test]
fn a_changed_bulk_header_resumes_at_the_first_different_item() {
    for final_item in [
        b"+\r\n".as_slice(),
        b":1\r\n",
        b"$-1\r\n",
        b"*0\r\n",
        b"$0\r\n\r\n",
        b"*1\r\n-ERR test\r\n",
    ] {
        let mut wire = b"*3\r\n$003\r\none\r\n$003\r\ntwo\r\n".to_vec();
        wire.extend_from_slice(final_item);
        let expected = Decoder::default()
            .decode_ref(final_item)
            .unwrap()
            .unwrap()
            .0
            .into_owned();
        let mut decoder = Decoder::default();
        for n in 0..wire.len() {
            assert_eq!(decoder.decode_ref(&wire[..n]), Ok(None));
        }
        let (array, used) = decoder.decode_ref(&wire).unwrap().unwrap();
        assert_eq!(
            array.into_owned(),
            Value::Array(vec![
                Value::Bulk(Some(b"one".to_vec())),
                Value::Bulk(Some(b"two".to_vec())),
                expected,
            ])
        );
        assert_eq!(used, wire.len());
    }
    let input = b"*2\r\n$1\r\nx\r\n$1\r\ny\r\n";
    let ordinary = Decoder::default().decode_ref(input).unwrap().unwrap();
    let strict = Decoder::new(Limits {
        line: 1,
        ..Limits::default()
    })
    .decode_ref(input)
    .unwrap()
    .unwrap();
    assert_eq!(ordinary, strict);
    let bad = b"*2\r\n$1\r\nx\r\n$1\r\ny\r!";
    assert_eq!(
        Decoder::default().decode_ref(bad),
        Err(Error::OutcomeUnknown)
    );
    let too_small = Limits {
        frame: input.len() - 1,
        ..Limits::default()
    };
    assert_eq!(
        Decoder::new(too_small).decode_ref(input),
        Err(Error::OutcomeUnknown)
    );
}

#[test]
fn mixed_short_headers_checkpoint_incomplete_bodies_without_reparsing_lines() {
    for (head, size) in [
        (b"$0\r\n".as_slice(), 0),
        (b"$9\r\n", 9),
        (b"$09\r\n", 9),
        (b"$009\r\n", 9),
        (b"$100\r\n", 100),
        (b"$999\r\n", 999),
    ] {
        let mut stream = b"*3\r\n$-1\r\n".to_vec();
        stream.extend_from_slice(head);
        let begin = stream.len();
        stream.resize(begin + size, b'\r');
        stream.extend_from_slice(b"\r\n");
        let end = stream.len();
        stream.extend_from_slice(b":7\r\n:8\r\n");
        let mut decoder = Decoder::default();
        for n in begin..end {
            assert_eq!(decoder.decode_ref(&stream[..n]), Ok(None));
            assert_eq!(decoder.bulk_end, end);
            assert_eq!(decoder.search, begin - 2);
        }
        let (frame, used) = decoder.decode_ref(&stream).unwrap().unwrap();
        assert_eq!(used, end + 4);
        assert_eq!(
            frame.into_owned(),
            Value::Array(vec![
                Value::Bulk(None),
                Value::Bulk(Some(vec![b'\r'; size])),
                Value::Integer(7),
            ])
        );
        assert_eq!(
            decoder.decode_ref(&stream[used..]),
            Ok(Some((Frame::Integer(8), 4)))
        );
        let cap = Limits {
            frame: end - 1,
            ..Limits::default()
        };
        assert_eq!(
            Decoder::new(cap).decode_ref(&stream[..begin]),
            Err(Error::OutcomeUnknown)
        );
        stream[end - 1] = b'!';
        let mut decoder = Decoder::default();
        assert_eq!(decoder.decode_ref(&stream[..begin]), Ok(None));
        assert_eq!(decoder.decode_ref(&stream), Err(Error::OutcomeUnknown));
    }
}

#[test]
fn a_partial_bulk_run_resumes_only_when_the_next_payload_is_complete() {
    for size in [0, 9, 10, 99, 100, 256, 999] {
        let value = Value::Bulk(Some(vec![0xff; size]));
        let mut cell = Vec::new();
        reference(&value, &mut cell);
        let mut wire = b"*4\r\n".to_vec();
        wire.extend(cell.repeat(3));
        let short = wire.len();
        wire.extend(b"+\r\n");
        let mut decoder = Decoder::new(Limits {
            frame: wire.len(),
            ..Limits::default()
        });
        // Complete length line and partial body on the third equal bulk.
        let heard = short - size - 2;
        assert_eq!(decoder.decode_ref(&wire[..heard]), Ok(None));
        assert_eq!(decoder.bulk_end, short);
        assert_eq!(decoder.stack[0], 2);
        for end in heard..short {
            assert_eq!(decoder.decode_ref(&wire[..end]), Ok(None));
            assert_eq!(decoder.stack[0], 2);
        }
        let (frame, used) = decoder.decode_ref(&wire).unwrap().unwrap();
        assert_eq!(used, wire.len());
        assert_eq!(
            frame.into_owned(),
            Value::Array(vec![
                value.clone(),
                value.clone(),
                value,
                Value::Simple(Vec::new())
            ])
        );
        assert_eq!(
            decoder.decode_ref(b":7\r\n"),
            Ok(Some((Frame::Integer(7), 4)))
        );
        wire[short - 1] = b'!';
        assert_eq!(decoder.decode_ref(&wire), Err(Error::OutcomeUnknown));
    }
}
