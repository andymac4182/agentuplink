//! Keep the TCP socket of a long device link out of a bad slow start.
//!
//! CUBIC leaves slow start early when HyStart takes a short rise in delay for
//! a full link. On a link of 50 ms or more it then needs seconds to grow back.
//! Reno has the same slow start without HyStart. With [`Mode::UntilLoss`], a
//! wrapped CUBIC socket on such a link uses Reno until the first confirmed
//! loss, and then CUBIC again. **Without a loss it stays on Reno.**
//!
//! It is off by default, works only on Linux, needs no privilege, and changes
//! nothing that the peer can see except the pace of the data. If anything is
//! unclear or fails, the socket stays on or returns to CUBIC.

mod control;
mod path;
mod shared;
mod state;
mod stream;
#[cfg_attr(target_os = "linux", path = "linux.rs")]
#[cfg_attr(not(target_os = "linux"), path = "other.rs")]
mod sys;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod wire;

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;

pub use path::{PathCounts, PathReader};
pub use shared::Snapshot;
pub use stream::StartStream;

use shared::{PROCESS, Process, Shared};
use state::{LONG_LINK, Refusal};

/// How a device socket starts.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    /// Leave the socket alone.
    #[default]
    System,
    /// Use Reno on a long link until the first confirmed loss.
    UntilLoss,
}

/// The setting of one relay or exit, with its counters. Clones share them.
#[derive(Clone, Debug, Default)]
pub struct TcpStart(Option<Arc<Shared>>);

impl TcpStart {
    /// The first call with [`Mode::UntilLoss`] checks once for the process
    /// whether the system can do it. If not, sockets are left alone.
    pub fn new(mode: Mode) -> Self {
        match mode {
            Mode::System => Self(None),
            Mode::UntilLoss => Self::with(&PROCESS, LONG_LINK),
        }
    }

    fn with(process: &'static Process, long_link: std::time::Duration) -> Self {
        process.usable.get_or_init(|| match sys::probe() {
            Ok(()) => {
                tracing::info!("tcp_slow_start=until-loss is on for long device links");
                true
            }
            Err(error) => {
                tracing::warn!(%error, "tcp_slow_start=until-loss cannot work here; device sockets are left alone");
                false
            }
        });
        Self(Some(Arc::new(Shared::new(process, long_link))))
    }

    /// Wrap a connected socket. Bytes always pass through unchanged.
    pub fn wrap(&self, stream: TcpStream) -> StartStream {
        let control = self.0.as_ref().and_then(|shared| {
            if shared.process.is_usable() {
                return Some(Box::new(control::Control::new(shared.clone())));
            }
            shared.count_refusal(Refusal::Unsupported);
            None
        });
        StartStream::new(stream, control)
    }

    /// Wrapped sockets may still change their algorithm. It becomes false if
    /// the system cannot do it, or once a return to CUBIC has failed.
    pub fn is_on(&self) -> bool {
        self.0
            .as_ref()
            .is_some_and(|shared| shared.process.is_usable())
    }

    /// The setting is [`Mode::UntilLoss`], also where the system cannot do it.
    pub fn is_configured(&self) -> bool {
        self.0.is_some()
    }

    /// The counters so far. They are all zero with [`Mode::System`].
    pub fn snapshot(&self) -> Snapshot {
        self.0.as_deref().map(Shared::snapshot).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Deserialize)]
    struct Config {
        #[serde(default)]
        mode: Mode,
    }

    #[test]
    fn the_setting_is_off_unless_named() {
        let mode = |text| toml::from_str::<Config>(text).map(|config| config.mode);
        assert_eq!(mode(""), Ok(Mode::System));
        assert_eq!(mode("mode = \"system\""), Ok(Mode::System));
        assert_eq!(mode("mode = \"until-loss\""), Ok(Mode::UntilLoss));
        assert!(mode("mode = \"reno\"").is_err());
        assert!(!TcpStart::default().is_on());
        assert_eq!(TcpStart::new(Mode::System).snapshot(), Snapshot::default());
    }
}
