//! The catalog shares three keys and four arguments across a renewal group.
//! This in-memory peer treats the script name as opaque and checks all fields
//! with a RESP encoder independent of the transport under test.
use std::io::Write;

pub const ROWS: usize = 32;
pub const HASH: &[u8] = b"0123456789abcdef0123456789abcdef01234567";
pub const SOURCE: &[u8] =
    b"local rows = {}\nfor i = 1, 32 do rows[i] = (i % 5 == 0) and 0 or 1 end\nreturn rows";
pub const MISS: &[u8] = b"-NOSCRIPT missing\r\n";
pub const WAIT: [&[u8]; 3] = [b"WAIT", b"1", b"250"];
pub const WAIT_WIRE: &[u8] = b"*3\r\n$4\r\nWAIT\r\n$1\r\n1\r\n$3\r\n250\r\n";

pub struct Batch {
    pub keys: Vec<String>,
    pub args: Vec<String>,
    pub evalsha: Vec<u8>,
    pub eval: Vec<u8>,
    pub reply: Vec<u8>,
    pub expected: [i64; ROWS],
}

impl Batch {
    pub fn new() -> Self {
        let mut keys = vec![
            "sample:incarnation".into(),
            "sample:run".into(),
            "sample:fence:node".into(),
        ];
        let mut args = vec![
            "deployment".into(),
            "run".into(),
            "node".into(),
            "boot".into(),
        ];
        for row in 0..ROWS {
            keys.push(format!(
                "sample:owner:tenant:00000000-0000-0000-0000-{row:012}"
            ));
            keys.push(format!(
                "sample:device:tenant:00000000-0000-0000-0000-{row:012}"
            ));
            args.push((1000 + row).to_string());
            args.push(format!("session-{row:04}"));
            args.push((1_800_000_000_000_000u64 + row as u64).to_string());
        }
        assert_eq!((keys.len(), args.len()), (67, 100));
        let request = |name: &[u8], body: &[u8]| {
            let mut wire = b"*170\r\n".to_vec();
            let fields = keys.iter().chain(&args).map(String::as_bytes);
            for field in [name, body, b"67"].into_iter().chain(fields) {
                write!(wire, "${}\r\n", field.len()).unwrap();
                wire.extend_from_slice(field);
                wire.extend_from_slice(b"\r\n");
            }
            wire
        };
        let evalsha = request(b"EVALSHA", HASH);
        let eval = request(b"EVAL", SOURCE);
        assert!(eval.len() > evalsha.len());
        let mut reply = b"*32\r\n".to_vec();
        let expected = std::array::from_fn(|i| {
            let result = if (i + 1) % 5 == 0 { 0 } else { 1 };
            write!(reply, ":{result}\r\n").unwrap();
            result
        });
        Self {
            keys,
            args,
            evalsha,
            eval,
            reply,
            expected,
        }
    }
}
