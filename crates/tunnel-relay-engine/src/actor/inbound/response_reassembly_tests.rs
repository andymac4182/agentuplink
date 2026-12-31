use super::*;

fn response_record(body: &[u8]) -> Vec<u8> {
    let length = u32::try_from(body.len()).expect("test record length fits u32");
    let mut record = Vec::with_capacity(4 + body.len());
    record.extend_from_slice(&length.to_be_bytes());
    record.extend_from_slice(body);
    record
}

#[test]
fn complete_single_frame_response_transfers_its_owned_storage() {
    let expected = response_record(b"single frame");
    let mut payload = Vec::with_capacity(expected.len());
    payload.extend_from_slice(&expected);
    let allocation = payload.as_ptr();
    let mut response_bytes = Vec::new();

    let mut received = None;
    assert!(visit_echo_responses(
        &mut response_bytes,
        payload,
        |record| {
            received = Some(record.into_owned());
            true
        }
    ));
    let actual = received.unwrap();
    assert_eq!(actual.as_ptr(), allocation);
    assert_eq!(actual, expected);
    assert_eq!(response_bytes.capacity(), 0);
}

#[test]
fn fragmented_maximum_echo_response_transfers_storage_without_growth_doubling() {
    let expected = response_record(&vec![0x6b; MAX_RESPONSE_RECORD_BODY_BYTES]);
    assert_eq!(expected.len(), MAX_RESPONSE_REASSEMBLY_BYTES);
    // Include room for the tail so the allocation identity can be checked.
    let mut first = Vec::with_capacity(expected.len());
    first.extend_from_slice(&expected[..wire::MAX_BODY_BYTES]);
    let allocation = first.as_ptr();
    let tail = expected[wire::MAX_BODY_BYTES..].to_vec();
    let mut partial = Vec::new();
    assert!(visit_echo_responses(&mut partial, first, |_| panic!(
        "incomplete"
    )));
    let mut complete = None;
    assert!(visit_echo_responses(&mut partial, tail, |record| {
        complete = Some(record.into_owned());
        true
    }));
    let actual = complete.unwrap();
    assert_eq!(actual.as_ptr(), allocation);
    assert_eq!(actual, expected);
    assert_eq!(partial.capacity(), 0);

    let mut fragments = expected.chunks(wire::MAX_BODY_BYTES);
    assert!(visit_echo_responses(
        &mut partial,
        fragments.next().unwrap().to_vec(),
        |_| false
    ));
    let mut received = 0;
    assert!(visit_echo_responses(
        &mut partial,
        fragments.next().unwrap().to_vec(),
        |record| {
            let actual = record.into_owned();
            assert_eq!(actual, expected);
            assert!(actual.capacity() <= expected.len() + 1024);
            received += 1;
            true
        }
    ));
    assert_eq!(received, 1);
}

#[test]
fn one_byte_response_fragments_grow_geometrically_with_a_bounded_tail() {
    let expected = response_record(&vec![1; MAX_RESPONSE_RECORD_BODY_BYTES]);
    let mut partial = Vec::new();
    let mut changes = 0;
    let mut records = 0;
    for &byte in &expected {
        let before = partial.capacity();
        assert!(visit_echo_responses(&mut partial, vec![byte], |record| {
            let record = record.into_owned();
            assert_eq!(record, expected);
            assert!(record.capacity() <= MAX_RESPONSE_REASSEMBLY_BYTES + 1024);
            records += 1;
            true
        }));
        changes += usize::from(partial.capacity() > before);
    }
    assert_eq!(records, 1);
    assert!(changes <= 19, "grew {changes} times");
    assert!(partial.is_empty());
}

#[test]
fn coalesced_records_preserve_order_and_trim_a_partial_tail() {
    let first = response_record(&[0x31; 32 * 1024]);
    let second = response_record(b"second");
    let partial_next_header = 18_u32.to_be_bytes();
    let mut payload = Vec::with_capacity(wire::MAX_BODY_BYTES);
    payload.extend_from_slice(&first);
    payload.extend_from_slice(&second);
    payload.extend_from_slice(&partial_next_header);
    let allocation = payload.as_ptr();
    let starting_capacity = payload.capacity();
    let mut partial = Vec::new();
    let mut records = Vec::new();
    assert!(visit_echo_responses(&mut partial, payload, |record| {
        records.push(record.into_owned());
        true
    }));
    assert_eq!(records[0].as_ptr(), allocation);
    assert_eq!(records, vec![first, second]);
    assert_eq!(partial, partial_next_header);
    assert!(partial.capacity() < starting_capacity);
}

#[test]
fn every_split_of_many_records_and_an_incomplete_header_is_equivalent() {
    let records = [
        response_record(&[]),
        response_record(b"abc"),
        response_record(&[3; 128]),
        response_record(b"a"),
        response_record(&[]),
    ];
    let mut wire = records.concat();
    wire.extend_from_slice(&[0, 0, 1]);
    for split in 0..=wire.len() {
        let mut received = Vec::new();
        let mut partial = Vec::new();
        for frag in [&wire[..split], &[], &wire[split..]] {
            assert!(visit_echo_responses(
                &mut partial,
                frag.to_vec(),
                |record| {
                    received.push(record.into_owned());
                    true
                }
            ));
        }
        assert_eq!(received, records, "split at {split}");
        assert_eq!(partial, [0, 0, 1]);
    }
}

#[test]
fn declared_length_does_not_reserve_and_oversized_headers_still_fail() {
    let valid = (MAX_RESPONSE_RECORD_BODY_BYTES as u32)
        .to_be_bytes()
        .to_vec();
    let mut partial = Vec::new();
    let capacity = valid.capacity();
    assert!(visit_echo_responses(&mut partial, valid, |_| panic!(
        "header only"
    )));
    assert_eq!(partial.capacity(), capacity);
    let invalid = (MAX_RESPONSE_RECORD_BODY_BYTES as u32 + 1).to_be_bytes();
    for split in 0..4 {
        let mut bytes = Vec::new();
        assert!(visit_echo_responses(
            &mut bytes,
            invalid[..split].to_vec(),
            |_| false
        ));
        assert!(!visit_echo_responses(
            &mut bytes,
            invalid[split..].to_vec(),
            |_| panic!("invalid")
        ));
        assert!(bytes.capacity() <= 8);
    }
}

#[test]
fn a_rejected_record_stops_the_rest_of_this_batch() {
    let mut seen = 0;
    let mut partial = Vec::new();
    assert!(!visit_echo_responses(
        &mut partial,
        vec![0; 64],
        |_record| {
            seen += 1;
            seen < 2
        }
    ));
    assert_eq!(seen, 2);
}

#[test]
fn terminal_cleanup_releases_response_storage_and_returns_charged_length() {
    let mut response_bytes = Vec::with_capacity(128 * 1024);
    response_bytes.extend_from_slice(&[0x55; 64 * 1024]);

    let partial = clear_response_reassembly(&mut response_bytes);

    assert_eq!(partial, 64 * 1024);
    assert!(response_bytes.is_empty());
    assert_eq!(response_bytes.capacity(), 0);
}
