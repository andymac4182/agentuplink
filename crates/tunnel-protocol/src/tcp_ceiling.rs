//! Startup check for the Linux TCP auto-tuning ceilings that limit one
//! device connection over a long round trip. See `docs/long-distance-links.md`.

/// Below this one exit cannot carry 1,000 calls/s of 64 KiB over a 200 ms
/// link. WebSocket reached 548 to 595 calls/s with 32 MiB.
pub const RECOMMENDED_TCP_CEILING: u64 = 64 * 1024 * 1024;

const FILES: [&str; 2] = ["/proc/sys/net/ipv4/tcp_rmem", "/proc/sys/net/ipv4/tcp_wmem"];

/// Read this process's network namespace. Hosts without these files, such as
/// macOS, report nothing.
#[must_use]
pub fn warning(program: &str) -> Option<String> {
    let [receive, send] = FILES.map(|path| std::fs::read_to_string(path).ok());
    describe(program, receive.as_deref()?, send.as_deref()?)
}

fn describe(program: &str, receive: &str, send: &str) -> Option<String> {
    let (receive, send) = (ceiling(receive)?, ceiling(send)?);
    (receive.min(send) < RECOMMENDED_TCP_CEILING).then(|| {
        format!(
            "{program}: warning: TCP buffer ceilings limit large transfers over long round trips: \
             tcp_rmem={receive} tcp_wmem={send} recommended={RECOMMENDED_TCP_CEILING} or more \
             (docs/long-distance-links.md)"
        )
    })
}

/// The kernel prints minimum, default and maximum bytes.
fn ceiling(triple: &str) -> Option<u64> {
    let mut values = triple.split_whitespace();
    let maximum = values.nth(2)?.parse().ok()?;
    values.next().is_none().then_some(maximum)
}

#[cfg(test)]
mod tests {
    use super::*;

    const WIDE: &str = "4096\t131072\t67108864\n";

    #[test]
    fn warns_when_either_ceiling_is_low() {
        let low = describe("relay", "4096\t131072\t6291456\n", WIDE).unwrap();
        assert!(low.starts_with("relay: warning:") && low.contains("tcp_rmem=6291456"));
        assert!(describe("exit", WIDE, "4096 16384 4194304").is_some());
        assert!(describe("exit", WIDE, "4096 16384 67108863").is_some());
        assert!(describe("exit", WIDE, "4096 16384 67108864").is_none());
        assert!(describe("exit", WIDE, WIDE).is_none());
        // 32 MiB was enough for the earlier threshold.
        assert!(describe("exit", WIDE, "4096 16384 33554432").is_some());
    }

    #[test]
    fn unreadable_values_stay_silent() {
        for bad in ["", "4096 131072", "4096 131072 x", "4096 131072 6291456 1"] {
            assert!(describe("relay", bad, WIDE).is_none(), "{bad:?}");
        }
    }
}
