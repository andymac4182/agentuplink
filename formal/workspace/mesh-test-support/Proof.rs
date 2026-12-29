#[path = "../../../crates/mesh-test-support/src/resp.rs"]
mod resp;

#[kani::proof]
#[kani::unwind(40)]
fn resp_parser_rejects_one_byte_short_prefix() {
    const FIRST: &[u8] = b"*2\r\n$3\r\nSET\r\n$1\r\nk\r\n";
    let mut pipeline = [0u8; 64];
    pipeline[..FIRST.len()].copy_from_slice(FIRST);
    let result = resp::parse_command(&pipeline[..FIRST.len() - 1]);
    assert!(result.is_none());
    kani::cover!(result.is_none());
}

#[kani::proof]
#[kani::unwind(40)]
fn resp_parser_consumes_only_the_first_pipeline_command() {
    const FIRST: &[u8] = b"*2\r\n$3\r\nSET\r\n$1\r\nk\r\n";
    const SECOND: &[u8] = b"*1\r\n$4\r\nPING\r\n";
    let mut pipeline = [0u8; 64];
    pipeline[..FIRST.len()].copy_from_slice(FIRST);
    pipeline[FIRST.len()..FIRST.len() + SECOND.len()].copy_from_slice(SECOND);
    let total = FIRST.len() + SECOND.len();

    let (command, consumed) = resp::parse_command(&pipeline[..total]).unwrap();
    assert_eq!(consumed, FIRST.len());
    assert_eq!(command.name, "SET");
    assert_eq!(command.args, [b"k".to_vec()]);
    assert!(!pipeline[consumed..total].is_empty());
    kani::cover!(consumed == FIRST.len());
    kani::cover!(!pipeline[consumed..total].is_empty());
}
