//! Exclusive, pull-based RESP2 MONITOR connections.

mod state;

use std::fmt;

use tokio::time::Instant;

use crate::{
    connect::Verified,
    error::{Error, Kind, Sent, Stage, Violation},
    line::Line,
    reply::{ReplyLimits, Value, Values},
    request::Request,
};

use state::{Event, State, transition};

/// Bounds each status record read from Redis MONITOR.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MonitorConfig {
    /// RESP2 byte, line, depth and value bounds for one record.
    pub reply: ReplyLimits,
}

impl Default for MonitorConfig {
    fn default() -> Self {
        Self {
            reply: ReplyLimits {
                bytes: 1024 * 1024,
                line: 64 * 1024,
                depth: 1,
                values: 1,
            },
        }
    }
}

/// One bounded RESP2 status record emitted by Redis MONITOR.
pub struct MonitorRecord {
    bytes: Vec<u8>,
}

impl MonitorRecord {
    /// The RESP2 status value, borrowed from this record.
    #[must_use]
    pub fn value(&self) -> Value<'_> {
        Values::new(&self.bytes, 1).next().unwrap_or(Value::Null)
    }

    /// The complete encoded RESP2 record size.
    #[must_use]
    pub fn wire_len(&self) -> usize {
        self.bytes.len()
    }
}

impl fmt::Debug for MonitorRecord {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MonitorRecord")
            .field("wire_len", &self.bytes.len())
            .finish()
    }
}

/// A separately verified connection owned by one MONITOR caller.
///
/// This socket is not shared or leased. `start` accepts one exact RESP2 `+OK`
/// acknowledgement, then `next` pulls one bounded status record at a time.
/// An in-progress operation owns the socket; an error or cancellation drops
/// it. This type has no queue, retry, reconnect, or replay path.
pub struct Monitor<S, I> {
    line: Option<Line<S>>,
    identity: I,
    config: MonitorConfig,
    state: State,
}

impl<S, I> Verified<S, I> {
    /// Keep this verified socket exclusive for Redis MONITOR.
    #[must_use]
    pub fn monitor(self, config: MonitorConfig) -> Monitor<S, I> {
        let mut line = self.line;
        line.limit(config.reply);
        Monitor {
            line: Some(line),
            identity: self.identity,
            config,
            state: State::Fresh,
        }
    }
}

impl<S, I> Monitor<S, I> {
    /// The identity established by the factory's endpoint check.
    #[must_use]
    pub fn identity(&self) -> &I {
        &self.identity
    }

    /// Send MONITOR and accept only its complete RESP2 `+OK` acknowledgement.
    ///
    /// A server error is returned as a typed `Kind::Server` reply. Other
    /// statuses and reply shapes are protocol errors. An expired deadline
    /// before dispatch leaves the verified socket available for this call.
    pub async fn start(&mut self, deadline: Instant) -> Result<(), Error>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        match self.state {
            State::Fresh => {}
            State::Active => {
                return Err(Error::unsent(
                    Kind::Refused("MONITOR is already started"),
                    Stage::Check,
                ));
            }
            State::Busy | State::Closed => {
                return Err(Error::unsent(Kind::Closed, Stage::Reply));
            }
        }
        if deadline <= Instant::now() {
            return Err(Error::unsent(Kind::TimedOut, Stage::Reply));
        }

        let mut operation = self.begin(Event::Start)?;
        operation
            .line()
            .write_stream_command(Request::new("MONITOR"), "MONITOR", deadline)
            .await?;
        let bytes = operation.line().read_stream_reply(deadline).await?;
        parse_startup(&bytes)?;
        operation.restore(Event::Started)?;
        Ok(())
    }

    /// Read exactly one bounded RESP2 status record before the absolute
    /// deadline. A timeout, malformed frame or canceled read retires the
    /// socket; this method never reconnects.
    pub async fn next(&mut self, deadline: Instant) -> Result<MonitorRecord, Error>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        match self.state {
            State::Active => {}
            State::Fresh => {
                return Err(Error::unsent(
                    Kind::Refused("MONITOR must be started before reading"),
                    Stage::Check,
                ));
            }
            State::Busy | State::Closed => {
                return Err(Error::unsent(Kind::Closed, Stage::Reply));
            }
        }

        let mut operation = self.begin(Event::Next)?;
        let bytes = operation.line().read_stream_reply(deadline).await?;
        let record = parse_record(bytes)?;
        operation.restore(Event::Record)?;
        Ok(record)
    }

    fn begin(&mut self, event: Event) -> Result<InFlight<'_, S, I>, Error> {
        let Some(next) = transition(self.state, event) else {
            return Err(Error::unsent(Kind::Closed, Stage::Reply));
        };
        self.state = next;
        match self.line.take() {
            Some(line) => Ok(InFlight {
                monitor: self,
                line: Some(line),
                restored: false,
            }),
            None => {
                self.state = transition(self.state, Event::Failed).unwrap_or(State::Closed);
                Err(Error::unsent(Kind::Closed, Stage::Reply))
            }
        }
    }
}

/// Drop closes the monitor if an operation errors or its future is cancelled.
struct InFlight<'a, S, I> {
    monitor: &'a mut Monitor<S, I>,
    line: Option<Line<S>>,
    restored: bool,
}

impl<S, I> InFlight<'_, S, I> {
    fn line(&mut self) -> &mut Line<S> {
        self.line
            .as_mut()
            .expect("an in-flight monitor operation owns its socket")
    }

    fn restore(mut self, event: Event) -> Result<(), Error> {
        let Some(next) = transition(self.monitor.state, event) else {
            return Err(protocol_error());
        };
        let Some(line) = self.line.take() else {
            return Err(Error::unsent(Kind::Closed, Stage::Reply));
        };
        self.monitor.state = next;
        self.monitor.line = Some(line);
        self.restored = true;
        Ok(())
    }
}

impl<S, I> Drop for InFlight<'_, S, I> {
    fn drop(&mut self) {
        if !self.restored {
            self.monitor.state =
                transition(self.monitor.state, Event::Failed).unwrap_or(State::Closed);
            self.monitor.line = None;
        }
    }
}

impl<S, I> fmt::Debug for Monitor<S, I> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Monitor")
            .field("config", &self.config)
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

fn parse_startup(bytes: &[u8]) -> Result<(), Error> {
    match Values::new(bytes, 1).next() {
        Some(Value::Status(b"OK")) => Ok(()),
        Some(Value::Error(error)) => Err(Error::answered(error).at(Stage::Reply)),
        _ => Err(protocol_error()),
    }
}

fn parse_record(bytes: Vec<u8>) -> Result<MonitorRecord, Error> {
    match Values::new(&bytes, 1).next() {
        Some(Value::Status(status)) if !status.is_empty() => Ok(MonitorRecord { bytes }),
        Some(Value::Error(error)) => Err(Error::answered(error).at(Stage::Reply)),
        _ => Err(protocol_error()),
    }
}

fn protocol_error() -> Error {
    Error::new(
        Kind::Protocol(Violation::Framing),
        Stage::Reply,
        Sent::Unknown,
    )
}

#[cfg(test)]
mod tests {
    use super::{parse_record, parse_startup};
    use crate::{Kind, Sent, Stage, Value};

    #[test]
    fn startup_requires_exact_ok_status_and_preserves_server_errors() {
        assert!(parse_startup(b"+OK\r\n").is_ok());
        for wire in [b"+OKAY\r\n".as_slice(), b":1\r\n", b"*0\r\n"] {
            assert!(parse_startup(wire).is_err(), "accepted {wire:?}");
        }
        let error = parse_startup(b"-NOPERM monitor disabled\r\n").unwrap_err();
        assert!(
            matches!(error.kind(), Kind::Server(server) if server.code() == Some("NOPERM") && server.line().text() == b"NOPERM monitor disabled")
        );
        assert_eq!(error.stage(), Stage::Reply);
        assert_eq!(error.sent(), Sent::Answered);
    }

    #[test]
    fn records_are_resp2_statuses_and_keep_server_errors_typed() {
        let record =
            parse_record(b"+1700000000.0 [0 127.0.0.1:6379] \"PING\"\r\n".to_vec()).unwrap();
        assert!(
            matches!(record.value(), Value::Status(status) if status.starts_with(b"1700000000.0 "))
        );
        assert!(!format!("{record:?}").contains("127.0.0.1"));
        assert!(parse_record(b":1\r\n".to_vec()).is_err());
        assert!(parse_record(b"+\r\n".to_vec()).is_err());
        let error = parse_record(b"-ERR monitor stopped\r\n".to_vec()).unwrap_err();
        assert!(matches!(error.kind(), Kind::Server(server) if server.code() == Some("ERR")));
        assert_eq!(error.sent(), Sent::Answered);
    }
}
