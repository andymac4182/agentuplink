//! Compare `redis-transport` with a small, independent RESP2 oracle.

use redis_transport::{Request, SharedConfig, Value, share_verified};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::{Duration, Instant},
};

#[derive(Debug, PartialEq, Eq)]
enum OracleValue<'a> {
    Status(&'a [u8]),
    Integer(i64),
    Bulk(&'a [u8]),
    Null,
    NullArray,
    Array(Vec<Self>),
    Error(&'a [u8]),
}

struct Oracle<'a> {
    wire: &'a [u8],
    at: usize,
}

impl<'a> Oracle<'a> {
    fn new(wire: &'a [u8]) -> Self {
        Self { wire, at: 0 }
    }

    fn line(&mut self) -> &'a [u8] {
        let rest = &self.wire[self.at..];
        let end = rest
            .windows(2)
            .position(|ending| ending == b"\r\n")
            .expect("RESP2 line has a CRLF ending");
        let line = &rest[..end];
        self.at += end + 2;
        line
    }

    fn take(&mut self, count: usize) -> &'a [u8] {
        let end = self.at.checked_add(count).expect("bulk length fits usize");
        let bytes = self.wire.get(self.at..end).expect("complete bulk body");
        self.at = end;
        bytes
    }

    fn value(&mut self) -> OracleValue<'a> {
        let marker = *self.wire.get(self.at).expect("RESP2 value marker");
        self.at += 1;
        match marker {
            b'+' => OracleValue::Status(self.line()),
            b':' => OracleValue::Integer(
                std::str::from_utf8(self.line())
                    .expect("integer is UTF-8")
                    .parse()
                    .expect("integer is decimal"),
            ),
            b'$' => {
                let length: i64 = std::str::from_utf8(self.line())
                    .expect("bulk length is UTF-8")
                    .parse()
                    .expect("bulk length is decimal");
                if length == -1 {
                    OracleValue::Null
                } else {
                    let body =
                        self.take(usize::try_from(length).expect("bulk length is nonnegative"));
                    assert_eq!(self.take(2), b"\r\n");
                    OracleValue::Bulk(body)
                }
            }
            b'*' => {
                let count: i64 = std::str::from_utf8(self.line())
                    .expect("array length is UTF-8")
                    .parse()
                    .expect("array length is decimal");
                if count == -1 {
                    OracleValue::NullArray
                } else {
                    let mut values = Vec::with_capacity(
                        usize::try_from(count).expect("array length is nonnegative"),
                    );
                    for _ in 0..count {
                        values.push(self.value());
                    }
                    OracleValue::Array(values)
                }
            }
            b'-' => OracleValue::Error(self.line()),
            other => panic!("unknown RESP2 marker {other:?}"),
        }
    }
}

fn oracle(wire: &[u8]) -> OracleValue<'_> {
    let mut parser = Oracle::new(wire);
    let value = parser.value();
    assert_eq!(parser.at, wire.len(), "oracle consumed the complete value");
    value
}

fn same(ours: Value<'_>, expected: &OracleValue<'_>) -> bool {
    match (ours, expected) {
        (Value::Status(ours), OracleValue::Status(expected)) => ours == *expected,
        (Value::Integer(ours), OracleValue::Integer(expected)) => ours == *expected,
        (Value::Bulk(ours), OracleValue::Bulk(expected)) => ours == *expected,
        (Value::Null, OracleValue::Null) | (Value::NullArray, OracleValue::NullArray) => true,
        (Value::Error(ours), OracleValue::Error(expected)) => ours.text() == *expected,
        (Value::Array(ours), OracleValue::Array(expected)) => {
            ours.len() == expected.len()
                && ours
                    .zip(expected.iter())
                    .all(|(ours, expected)| same(ours, expected))
        }
        _ => false,
    }
}

struct Dice(u64);

impl Dice {
    fn roll(&mut self, sides: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % sides as u64) as usize
    }

    fn write(&mut self, wire: &mut Vec<u8>, depth: usize) {
        match self.roll(if depth < 4 { 9 } else { 6 }) {
            0 => wire.extend_from_slice(b"+QUEUED\r\n"),
            1 => {
                let number = [0, -1, i64::MIN, i64::MAX, 7_000][self.roll(5)];
                wire.extend_from_slice(format!(":{number}\r\n").as_bytes());
            }
            2 => {
                let length = [0, 1, 9, 10, 255, 5_000][self.roll(6)];
                wire.extend_from_slice(format!("${length}\r\n").as_bytes());
                wire.extend((0..length).map(|at| b"\r\n$*:\0\xffa"[at % 8]));
                wire.extend_from_slice(b"\r\n");
            }
            3 => wire.extend_from_slice(b"$-1\r\n"),
            4 => wire.extend_from_slice(b"*-1\r\n"),
            5 => wire.extend_from_slice(b"-WRONGTYPE of value\r\n"),
            _ => {
                let count = self.roll(6);
                wire.extend_from_slice(format!("*{count}\r\n").as_bytes());
                for _ in 0..count {
                    self.write(wire, depth + 1);
                }
            }
        }
    }
}

#[tokio::test]
async fn transport_matches_local_resp2_oracle() {
    let (ours, mut peer) = tokio::io::duplex(1_000);
    let shared = share_verified(ours, SharedConfig::default());
    let mut dice = Dice(0x5eed);
    for _ in 0..3_000 {
        let mut wire = Vec::new();
        dice.write(&mut wire, 0);
        let expected = oracle(&wire);
        // Two in one request, so that an error is a value too.
        let request = Request::new("PING").and("PING");
        let answered = async {
            peer.read_exact(&mut [0; 28]).await.unwrap();
            peer.write_all(&wire.repeat(2)).await.unwrap();
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        let (reply, ()) = tokio::join!(shared.run(request, deadline), answered);
        let reply = reply.unwrap();
        assert_eq!(reply.values().len(), 2);
        for value in reply.values() {
            assert!(same(value, &expected), "{}", wire.escape_ascii());
        }
    }
}
