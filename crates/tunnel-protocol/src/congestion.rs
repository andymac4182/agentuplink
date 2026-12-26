//! Congestion controllers for the device sockets. Each peer chooses how it
//! sends, so the relay and the exit can be configured independently.
//!
//! HTTP/3 brings its own controller, on every platform. WebSocket and HTTP/2
//! run on TCP, where the operating system has it.

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MasqueCongestion {
    /// Back off on every lost packet. The release default.
    #[default]
    Cubic,
    /// Estimate bandwidth and round trip instead. Keeps more throughput on a
    /// long link with random loss. Quinn's implementation is experimental.
    Bbr,
}

/// What a WebSocket or HTTP/2 device socket asks the operating system for.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TcpCongestion {
    /// Leave the operating system's own choice alone. The release default.
    #[default]
    System,
    Cubic,
    /// Linux only, and only where the kernel offers it to this process.
    Bbr,
}

impl TcpCongestion {
    /// The kernel's name for it, or `None` to leave the socket alone.
    pub fn kernel_name(self) -> Option<&'static str> {
        match self {
            Self::System => None,
            Self::Cubic => Some("cubic"),
            Self::Bbr => Some("bbr"),
        }
    }
}

/// Why this host will not honour `choice`, if it will not. Linux gives an
/// ordinary process only the controllers an administrator allows, and an
/// absent one is not loaded on request.
#[must_use]
pub fn tcp_warning(program: &str, choice: TcpCongestion) -> Option<String> {
    let wanted = choice.kernel_name()?;
    if !cfg!(target_os = "linux") {
        return Some(format!(
            "{program}: warning: tcp congestion \"{wanted}\" is a Linux setting; this host keeps its own"
        ));
    }
    let read = |name| std::fs::read_to_string(format!("/proc/sys/net/ipv4/{name}")).ok();
    describe(
        program,
        wanted,
        &read("tcp_allowed_congestion_control")?,
        &read("tcp_congestion_control")?,
    )
}

fn describe(program: &str, wanted: &str, allowed: &str, current: &str) -> Option<String> {
    let current = current.trim();
    (current != wanted && !allowed.split_whitespace().any(|name| name == wanted)).then(|| {
        format!(
            "{program}: warning: this host does not allow tcp congestion \"{wanted}\", so device \
             connections may keep \"{current}\" (docs/device-transports.md)"
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn warns_only_when_the_kernel_would_refuse() {
        let ask = |allowed, current| describe("exit", "bbr", allowed, current);
        assert!(ask("reno cubic bbr\n", "cubic\n").is_none());
        assert!(ask("reno\n", "bbr\n").is_none());
        let refused = ask("reno cubic\n", "cubic\n").unwrap();
        assert!(refused.contains("\"bbr\"") && refused.contains("\"cubic\""));
        assert!(tcp_warning("exit", TcpCongestion::System).is_none());
    }

    #[test]
    fn names_are_the_kernels() {
        for (text, name) in [
            ("system", None),
            ("cubic", Some("cubic")),
            ("bbr", Some("bbr")),
        ] {
            let choice: TcpCongestion = serde_json::from_str(&format!("\"{text}\"")).unwrap();
            assert_eq!(choice.kernel_name(), name);
        }
    }
}
