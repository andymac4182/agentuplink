#[path = "../../../crates/tunnel-test-harness/src/acceptance/helpers/response_head.rs"]
mod response_head;

use response_head::{MAX_HEAD_BYTES, Progress, progress};

#[kani::proof]
fn held_response_head_reads_only_until_its_terminator_or_cap() {
    let bytes: usize = kani::any();
    let terminated: bool = kani::any();
    let state = progress(bytes, terminated);

    assert_eq!(
        state == Progress::ReadByte,
        bytes < MAX_HEAD_BYTES && !terminated
    );
    assert_eq!(
        state == Progress::Complete,
        bytes <= MAX_HEAD_BYTES && terminated
    );

    kani::cover!(bytes == MAX_HEAD_BYTES - 1 && state == Progress::ReadByte);
    kani::cover!(bytes == MAX_HEAD_BYTES && state == Progress::Complete);
    kani::cover!(bytes == MAX_HEAD_BYTES && state == Progress::Limit);
    kani::cover!(bytes == MAX_HEAD_BYTES + 1 && terminated && state == Progress::Limit);
}
