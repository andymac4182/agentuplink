#[path = "../../../crates/tunnel-cua-device/src/client/framing.rs"]
mod framing;

#[kani::proof]
fn declared_length_requires_the_entire_identity_body() {
    let declared: Option<usize> = kani::any();
    let chunked: bool = kani::any();
    let received: usize = kani::any();
    let accepted = framing::body_length_matches(declared, chunked, received);

    assert_eq!(
        accepted,
        match declared {
            None => true,
            Some(expected) => !chunked && received == expected,
        }
    );

    kani::cover!(declared.is_none() && chunked && accepted);
    kani::cover!(declared == Some(received) && chunked && !accepted);
    kani::cover!(declared == Some(1) && received == 1 && accepted);
    kani::cover!(declared == Some(2) && received == 1 && !chunked && !accepted);
}

#[kani::proof]
fn chunk_end_is_bounded_and_accounts_for_the_separator() {
    let size: usize = kani::any();
    let received: usize = kani::any();
    let end = framing::chunk_end(size, received);
    let expected_end = (size as u128) + 2;

    assert_eq!(end.is_some(), expected_end <= received as u128);
    if let Some(end) = end {
        assert_eq!(end as u128, expected_end);
        assert!(end <= received);
    }

    kani::cover!(size == usize::MAX && received == usize::MAX && end.is_none());
    kani::cover!(size == 3 && received == 4 && end.is_none());
    kani::cover!(size == 3 && received == 5 && end == Some(received));
}
