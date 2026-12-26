//! Read command arrays from a buffered test Redis client connection.
//!
//! The fixture owns socket reads, buffer limits, scheduling and replies.
//! This module only handles the RESP2 array of bulk strings sent by redis-rs.

/// A command received by a test server.
#[derive(Debug)]
pub struct ParsedCommand {
    /// The command name in uppercase ASCII.
    pub name: String,
    /// Unmodified binary arguments in wire order.
    pub args: Vec<Vec<u8>>,
}

/// Parse one complete command and report the prefix length to consume.
/// A partial or malformed array returns `None`. Leave any pipelined
/// commands in the buffer for the next call.
pub fn parse_command(bytes: &[u8]) -> Option<(ParsedCommand, usize)> {
    let (count, mut offset) = integer_line(bytes, 0, b'*')?;
    let mut name = None;
    let mut args = Vec::new();
    for index in 0..count {
        let (length, start) = integer_line(bytes, offset, b'$')?;
        let end = start.checked_add(length)?;
        offset = end.checked_add(2)?;
        if bytes.get(end..offset)? != b"\r\n" {
            return None;
        }
        if index == 0 {
            name = Some(String::from_utf8_lossy(&bytes[start..end]).to_ascii_uppercase());
        } else {
            args.push(bytes[start..end].to_vec());
        }
    }
    Some((ParsedCommand { name: name?, args }, offset))
}

fn integer_line(bytes: &[u8], start: usize, marker: u8) -> Option<(usize, usize)> {
    let rest = bytes.get(start..)?.strip_prefix(&[marker])?;
    let end = rest.windows(2).position(|pair| pair == b"\r\n")?;
    let value = std::str::from_utf8(&rest[..end]).ok()?.parse().ok()?;
    Some((value, start + end + 3))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fragmented_and_pipelined_commands_preserve_bytes_and_boundaries() {
        let first = b"*3\r\n$3\r\nsEt\r\n$0\r\n\r\n$4\r\n\xff\r\n\0\r\n";
        let second = b"*1\r\n$4\r\nPING\r\n";
        for end in 0..first.len() {
            assert!(parse_command(&first[..end]).is_none());
        }
        let pipeline = [first.as_slice(), second.as_slice()].concat();
        let (set, consumed) = parse_command(&pipeline).unwrap();
        assert_eq!(consumed, first.len());
        assert_eq!(set.name, "SET");
        assert_eq!(set.args, [Vec::new(), b"\xff\r\n\0".to_vec()]);
        let (ping, consumed) = parse_command(&pipeline[consumed..]).unwrap();
        assert_eq!(consumed, second.len());
        assert_eq!(ping.name, "PING");
        assert!(ping.args.is_empty());
    }

    #[test]
    fn incomplete_or_invalid_lengths_never_produce_a_command() {
        assert!(parse_command(b"*0\r\n").is_none());
        assert!(parse_command(b"*1\r\n$4\r\nPINGxx").is_none());
        let too_long = format!("*1\r\n${}\r\n", usize::MAX);
        assert!(parse_command(too_long.as_bytes()).is_none());
    }
}
