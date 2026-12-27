//! What a connector tells the program that started it
//! (docs/public-services.md, "Connector protocol").

use serde::Serialize;

/// The version of the events, the arguments and the environment.
pub const PROTOCOL: u32 = 1;

/// One line on standard output.  Members may be added within a version;
/// a reader ignores what it does not know.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(
    tag = "event",
    rename_all = "snake_case",
    rename_all_fields = "camelCase"
)]
pub enum Event {
    Started {
        protocol: u32,
        version: &'static str,
    },
    Connected {
        hostname: String,
        origin: String,
    },
    Disconnected {
        code: Disconnect,
        retry_in_ms: u64,
    },
    Origin {
        origin: String,
    },
    Rejected {
        code: Rejection,
    },
    Heartbeat {
        connected: bool,
    },
    /// It takes connections that the relay cannot read, and proves this key
    /// on them.
    Sealed {
        key: String,
        only: bool,
    },
    /// Where it takes those connections itself, with no relay between.
    Direct {
        at: Vec<String>,
    },
    /// An app used an invite.
    AppApproved {
        id: String,
        name: String,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Disconnect {
    /// The relay did not answer, or could not let the device join now.
    RelayUnavailable,
    /// The device joined and no session became ready.
    SessionFailed,
    /// A session was ready and ended.
    SessionEnded,
}

/// Only a new token helps.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Rejection {
    TokenUnknown,
    DeviceRevoked,
    /// Another connector joined with this token and a newer key.
    KeyReplaced,
}

/// Where a connector reports to.
pub trait Observer: Send + Sync + 'static {
    fn event(&self, event: &Event);
    /// Text for people.  It never holds a credential.
    fn note(&self, _text: &str) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Programs read these lines, so their text is an interface.
    #[test]
    fn the_events_are_pinned() {
        for (event, line) in [
            (
                Event::Started {
                    protocol: PROTOCOL,
                    version: "1.2.3",
                },
                r#"{"event":"started","protocol":1,"version":"1.2.3"}"#,
            ),
            (
                Event::Connected {
                    hostname: "a.test".into(),
                    origin: "http://127.0.0.1:80".into(),
                },
                r#"{"event":"connected","hostname":"a.test","origin":"http://127.0.0.1:80"}"#,
            ),
            (
                Event::Disconnected {
                    code: Disconnect::SessionEnded,
                    retry_in_ms: 1500,
                },
                r#"{"event":"disconnected","code":"session_ended","retryInMs":1500}"#,
            ),
            (
                Event::Origin {
                    origin: "http://[::1]:80".into(),
                },
                r#"{"event":"origin","origin":"http://[::1]:80"}"#,
            ),
            (
                Event::Rejected {
                    code: Rejection::TokenUnknown,
                },
                r#"{"event":"rejected","code":"token_unknown"}"#,
            ),
            (
                Event::Heartbeat { connected: true },
                r#"{"event":"heartbeat","connected":true}"#,
            ),
            (
                Event::Sealed {
                    key: "k".into(),
                    only: true,
                },
                r#"{"event":"sealed","key":"k","only":true}"#,
            ),
            (
                Event::Direct {
                    at: vec!["192.168.1.5:7443".into()],
                },
                r#"{"event":"direct","at":["192.168.1.5:7443"]}"#,
            ),
            (
                Event::AppApproved {
                    id: "i".into(),
                    name: "Phone".into(),
                },
                r#"{"event":"app_approved","id":"i","name":"Phone"}"#,
            ),
        ] {
            assert_eq!(serde_json::to_string(&event).expect("JSON"), line);
        }
    }
}
