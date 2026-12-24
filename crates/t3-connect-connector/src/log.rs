//! Log lines in `cloudflared`'s default format.  T3 Code matches on some of
//! them, so their text is part of this crate's interface.

use std::sync::Arc;

use chrono::{SecondsFormat, Utc};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Level {
    Info,
    Warn,
    Error,
}

impl Level {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "INF",
            Self::Warn => "WRN",
            Self::Error => "ERR",
        }
    }
}

type Sink = dyn Fn(Level, &str) + Send + Sync;

/// Where log lines go: standard error for the program, a test's own sink in a
/// test.
#[derive(Clone)]
pub struct Log(Arc<Sink>);

impl std::fmt::Debug for Log {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Log")
    }
}

impl Log {
    #[must_use]
    pub fn new(sink: impl Fn(Level, &str) + Send + Sync + 'static) -> Self {
        Self(Arc::new(sink))
    }

    #[must_use]
    pub fn stderr() -> Self {
        Self::new(|level, message| {
            let now = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
            eprintln!("{now} {} {message}", level.as_str());
        })
    }

    pub fn info(&self, message: &str) {
        (self.0)(Level::Info, message);
    }

    pub fn warn(&self, message: &str) {
        (self.0)(Level::Warn, message);
    }

    pub fn error(&self, message: &str) {
        (self.0)(Level::Error, message);
    }

    /// The line T3 Code counts before it asks its server to replace a tunnel.
    pub fn rejected(&self) {
        self.error(
            "Register tunnel error from server side error=\"Unauthorized: Invalid tunnel secret\" connIndex=0",
        );
    }

    /// The line T3 Code waits for.  The protocol is neither `quic` nor
    /// `http2`, so it changes none of T3 Code's transport fallbacks.
    pub fn registered(&self, session: &str) {
        self.info(&format!(
            "Registered tunnel connection connIndex=0 connection={session} protocol=websocket"
        ));
    }

    pub fn unregistered(&self) {
        self.info("Unregistered tunnel connection connIndex=0");
    }
}
