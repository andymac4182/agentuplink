//! redis-rs reads the same in what this crate lets through.

use redis_transport::{Request, SharedConfig, Value, share_verified};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::{Duration, Instant},
};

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

fn same(ours: Value<'_>, theirs: &redis::Value) -> bool {
    match (ours, theirs) {
        (Value::Status(b"OK"), redis::Value::Okay) => true,
        (Value::Status(ours), redis::Value::SimpleString(theirs)) => ours == theirs.as_bytes(),
        (Value::Integer(ours), redis::Value::Int(theirs)) => ours == *theirs,
        (Value::Bulk(ours), redis::Value::BulkString(theirs)) => ours == theirs,
        (Value::Null | Value::NullArray, redis::Value::Nil) => true,
        (Value::Error(ours), redis::Value::ServerError(theirs)) => {
            ours.code() == Some(theirs.code())
        }
        (Value::Array(ours), redis::Value::Array(theirs)) => {
            ours.len() == theirs.len() && ours.zip(theirs).all(|(ours, theirs)| same(ours, theirs))
        }
        _ => false,
    }
}

#[tokio::test]
async fn both_read_the_same_answers() {
    let (ours, mut theirs) = tokio::io::duplex(1_000);
    let shared = share_verified(ours, SharedConfig::default());
    let mut dice = Dice(0x5eed);
    for _ in 0..3_000 {
        let mut wire = Vec::new();
        dice.write(&mut wire, 0);
        let expected = redis::parse_redis_value(&wire).unwrap();
        // Two in one request, so that an error is a value too.
        let request = Request::new("PING").and("PING");
        let answered = async {
            theirs.read_exact(&mut [0; 28]).await.unwrap();
            theirs.write_all(&wire.repeat(2)).await.unwrap();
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
