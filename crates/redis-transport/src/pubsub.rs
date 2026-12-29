//! Exclusive, pull-based RESP2 Pub/Sub connections.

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

pub use state::PubSubMode;
use state::{Action, Event, FrameKind, State, command_name, frame_kind, transition};

/// Bounds each subscription request and each message read from Redis.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PubSubConfig {
    /// Maximum subscribed channels, patterns or shard channels on this socket.
    pub max_subscriptions: usize,
    /// Maximum bytes in one binary channel or pattern name.
    pub max_subject_bytes: usize,
    /// Maximum encoded bytes in one subscription command.
    pub max_command_bytes: usize,
    /// Per-frame RESP2 bounds. A frame is one acknowledgement or message.
    pub reply: ReplyLimits,
}

impl Default for PubSubConfig {
    fn default() -> Self {
        Self {
            max_subscriptions: 128,
            max_subject_bytes: 1024,
            max_command_bytes: 16 * 1024,
            reply: ReplyLimits {
                bytes: 1024 * 1024,
                line: 64 * 1024,
                depth: 4,
                values: 16,
            },
        }
    }
}

/// One subscription acknowledgement or published RESP2 message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PubSubFrameKind {
    /// A channel, pattern or shard subscription was added.
    Subscribed(PubSubMode),
    /// A channel, pattern or shard subscription was removed.
    Unsubscribed(PubSubMode),
    /// A channel, pattern or shard message was received.
    Message(PubSubMode),
}

/// One bounded Pub/Sub frame, kept in its original RESP2 wire form.
pub struct PubSubFrame {
    bytes: Vec<u8>,
    kind: PubSubFrameKind,
}

impl PubSubFrame {
    /// Whether this is an acknowledgement or a data message, and its family.
    #[must_use]
    pub fn kind(&self) -> PubSubFrameKind {
        self.kind
    }

    /// The parsed RESP2 array. Its binary fields borrow this frame.
    #[must_use]
    pub fn value(&self) -> Value<'_> {
        Values::new(&self.bytes, 1).next().unwrap_or(Value::Null)
    }

    /// The complete encoded frame size, including RESP2 framing.
    #[must_use]
    pub fn wire_len(&self) -> usize {
        self.bytes.len()
    }
}

impl fmt::Debug for PubSubFrame {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PubSubFrame")
            .field("kind", &self.kind)
            .field("wire_len", &self.bytes.len())
            .finish()
    }
}

/// A separately verified connection owned by one Pub/Sub caller.
///
/// This connection has no retry, reconnect, implicit resubscribe or internal
/// message queue. `next` applies the caller's deadline and the configured
/// RESP2 frame budget; the caller controls when another frame is read.
pub struct PubSub<S, I> {
    line: Option<Line<S>>,
    identity: I,
    config: PubSubConfig,
    state: State,
}

impl<S, I> Verified<S, I> {
    /// Keep this verified socket exclusive for Pub/Sub. It cannot be shared
    /// or leased afterwards; make another factory connection for producers.
    #[must_use]
    pub fn pubsub(self, config: PubSubConfig) -> PubSub<S, I> {
        let mut line = self.line;
        line.limit(config.reply);
        PubSub {
            line: Some(line),
            identity: self.identity,
            config,
            state: State::Fresh,
        }
    }
}

impl<S, I> PubSub<S, I> {
    /// The identity established by the factory's endpoint check.
    #[must_use]
    pub fn identity(&self) -> &I {
        &self.identity
    }

    /// The number of active subscriptions reported in the most recent ack.
    #[must_use]
    pub fn active_subscriptions(&self) -> usize {
        match self.state {
            State::Selected { active, .. } => active,
            State::Fresh | State::Closed => 0,
        }
    }

    /// Send a `SUBSCRIBE`, `PSUBSCRIBE` or `SSUBSCRIBE` command.
    ///
    /// The command is bounded before encoding. Acknowledgements are read by
    /// `next`; messages may arrive between acknowledgements.
    pub async fn subscribe(
        &mut self,
        mode: PubSubMode,
        subjects: &[&[u8]],
        deadline: Instant,
    ) -> Result<(), Error>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        self.command(mode, Action::Subscribe, subjects, deadline)
            .await
    }

    /// Send an `UNSUBSCRIBE`, `PUNSUBSCRIBE` or `SUNSUBSCRIBE` command for
    /// the named subscriptions. Empty subject lists are refused.
    pub async fn unsubscribe(
        &mut self,
        mode: PubSubMode,
        subjects: &[&[u8]],
        deadline: Instant,
    ) -> Result<(), Error>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        self.command(mode, Action::Unsubscribe, subjects, deadline)
            .await
    }

    /// Read one checked acknowledgement or message before the absolute
    /// deadline. A timeout, malformed frame or canceled in-progress read
    /// makes this connection unusable; this method never reconnects.
    pub async fn next(&mut self, deadline: Instant) -> Result<PubSubFrame, Error>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let mode = match self.state {
            State::Selected { mode, .. } => mode,
            State::Fresh => {
                return Err(Error::unsent(
                    Kind::Refused("Pub/Sub must be started before reading"),
                    Stage::Check,
                ));
            }
            State::Closed => return Err(Error::unsent(Kind::Closed, Stage::Reply)),
        };
        let previous = self.state;
        let mut line = self.take_line()?;
        let bytes = line.read_stream_reply(deadline).await?;
        let (kind, event) = parse_frame(mode, &bytes)?;
        self.state = transition(previous, event, self.config.max_subscriptions)
            .ok_or_else(protocol_error)?;
        self.line = Some(line);
        Ok(PubSubFrame { bytes, kind })
    }

    async fn command(
        &mut self,
        mode: PubSubMode,
        action: Action,
        subjects: &[&[u8]],
        deadline: Instant,
    ) -> Result<(), Error>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let command = command_name(mode, action);
        if subjects.is_empty() {
            return Err(Error::unsent(
                Kind::Refused("Pub/Sub commands require explicit subjects"),
                Stage::Check,
            ));
        }
        if subjects.len() > self.config.max_subscriptions {
            return Err(Error::unsent(Kind::TooLarge, Stage::Check));
        }
        let bytes = command_size(command.len(), subjects, self.config.max_subject_bytes)?;
        if bytes > self.config.max_command_bytes {
            return Err(Error::unsent(Kind::TooLarge, Stage::Check));
        }
        let event = Event::Begin {
            mode,
            action,
            acknowledgements: subjects.len(),
        };
        let Some(next) = transition(self.state, event, self.config.max_subscriptions) else {
            return Err(Error::unsent(
                Kind::Refused("Pub/Sub mode or acknowledgement sequence is not ready"),
                Stage::Check,
            ));
        };
        let mut request = Request::new(command);
        for &subject in subjects {
            request = request.arg(subject);
        }
        if deadline <= Instant::now() {
            return Err(Error::unsent(Kind::TimedOut, Stage::Reply));
        }
        let mut line = self.take_line()?;
        line.write_stream_command(request, command, deadline)
            .await?;
        self.state = next;
        self.line = Some(line);
        Ok(())
    }

    // The in-progress future owns the socket. An error or cancellation leaves
    // no socket in the connection and drops the transport immediately.
    fn take_line(&mut self) -> Result<Line<S>, Error> {
        self.state = transition(self.state, Event::Failed, self.config.max_subscriptions)
            .unwrap_or(State::Closed);
        self.line
            .take()
            .ok_or_else(|| Error::unsent(Kind::Closed, Stage::Reply))
    }
}

impl<S, I> fmt::Debug for PubSub<S, I> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PubSub")
            .field("config", &self.config)
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

fn command_size(
    command: usize,
    subjects: &[&[u8]],
    max_subject_bytes: usize,
) -> Result<usize, Error> {
    let mut bytes = command.saturating_add(32);
    for subject in subjects {
        if subject.len() > max_subject_bytes {
            return Err(Error::unsent(Kind::TooLarge, Stage::Check));
        }
        bytes = bytes
            .checked_add(subject.len())
            .and_then(|bytes| bytes.checked_add(32))
            .ok_or_else(|| Error::unsent(Kind::TooLarge, Stage::Check))?;
    }
    Ok(bytes)
}

fn parse_frame(mode: PubSubMode, bytes: &[u8]) -> Result<(PubSubFrameKind, Event), Error> {
    let Some(value) = Values::new(bytes, 1).next() else {
        return Err(protocol_error());
    };
    let mut fields = match value {
        Value::Array(fields) => fields,
        Value::Error(error) => return Err(Error::answered(error).at(Stage::Reply)),
        _ => return Err(protocol_error()),
    };
    let Some(Value::Bulk(label)) = fields.next() else {
        return Err(protocol_error());
    };
    let Some(frame) = frame_kind(mode, label) else {
        return Err(protocol_error());
    };
    let (public, event) = match frame {
        FrameKind::Subscribed => {
            if !matches!(fields.next(), Some(Value::Bulk(_))) {
                return Err(protocol_error());
            }
            let Some(Value::Integer(count)) = fields.next() else {
                return Err(protocol_error());
            };
            let count = usize::try_from(count).map_err(|_| protocol_error())?;
            (
                PubSubFrameKind::Subscribed(mode),
                Event::Acknowledged {
                    mode,
                    action: Action::Subscribe,
                    active: count,
                },
            )
        }
        FrameKind::Unsubscribed => {
            if !matches!(fields.next(), Some(Value::Bulk(_))) {
                return Err(protocol_error());
            }
            let Some(Value::Integer(count)) = fields.next() else {
                return Err(protocol_error());
            };
            let count = usize::try_from(count).map_err(|_| protocol_error())?;
            (
                PubSubFrameKind::Unsubscribed(mode),
                Event::Acknowledged {
                    mode,
                    action: Action::Unsubscribe,
                    active: count,
                },
            )
        }
        FrameKind::Message => {
            let fields_ok = match mode {
                PubSubMode::Channels | PubSubMode::Shards => {
                    matches!(fields.next(), Some(Value::Bulk(_)))
                        && matches!(fields.next(), Some(Value::Bulk(_)))
                }
                PubSubMode::Patterns => {
                    matches!(fields.next(), Some(Value::Bulk(_)))
                        && matches!(fields.next(), Some(Value::Bulk(_)))
                        && matches!(fields.next(), Some(Value::Bulk(_)))
                }
            };
            if !fields_ok {
                return Err(protocol_error());
            }
            (PubSubFrameKind::Message(mode), Event::Message { mode })
        }
    };
    if fields.next().is_some() {
        return Err(protocol_error());
    }
    Ok((public, event))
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
    use super::*;

    #[test]
    fn each_family_accepts_only_its_resp2_event_labels() {
        for (mode, yes, no) in [
            (
                PubSubMode::Channels,
                b"message".as_slice(),
                b"pmessage".as_slice(),
            ),
            (
                PubSubMode::Patterns,
                b"pmessage".as_slice(),
                b"smessage".as_slice(),
            ),
            (
                PubSubMode::Shards,
                b"smessage".as_slice(),
                b"message".as_slice(),
            ),
        ] {
            assert_eq!(frame_kind(mode, yes), Some(FrameKind::Message));
            assert_eq!(frame_kind(mode, no), None);
        }
    }

    #[test]
    fn events_require_the_exact_mode_specific_resp2_shape() {
        let channel = b"*3\r\n$7\r\nmessage\r\n$5\r\ntopic\r\n$0\r\n\r\n";
        assert!(matches!(
            parse_frame(PubSubMode::Channels, channel),
            Ok((
                PubSubFrameKind::Message(PubSubMode::Channels),
                Event::Message { .. }
            ))
        ));
        assert!(parse_frame(PubSubMode::Patterns, channel).is_err());
        let pattern = b"*4\r\n$8\r\npmessage\r\n$3\r\na:*\r\n$5\r\ntopic\r\n$3\r\nmsg\r\n";
        assert!(parse_frame(PubSubMode::Patterns, pattern).is_ok());
        assert!(parse_frame(PubSubMode::Channels, pattern).is_err());
        let shard = b"*3\r\n$8\r\nsmessage\r\n$5\r\ntopic\r\n$3\r\nmsg\r\n";
        assert!(parse_frame(PubSubMode::Shards, shard).is_ok());
        assert!(parse_frame(PubSubMode::Channels, shard).is_err());
    }

    #[test]
    fn channel_pattern_and_shard_acknowledgements_match_their_wire_names() {
        for (mode, label, action) in [
            (
                PubSubMode::Channels,
                b"subscribe".as_slice(),
                Action::Subscribe,
            ),
            (
                PubSubMode::Patterns,
                b"psubscribe".as_slice(),
                Action::Subscribe,
            ),
            (
                PubSubMode::Shards,
                b"ssubscribe".as_slice(),
                Action::Subscribe,
            ),
            (
                PubSubMode::Channels,
                b"unsubscribe".as_slice(),
                Action::Unsubscribe,
            ),
            (
                PubSubMode::Patterns,
                b"punsubscribe".as_slice(),
                Action::Unsubscribe,
            ),
            (
                PubSubMode::Shards,
                b"sunsubscribe".as_slice(),
                Action::Unsubscribe,
            ),
        ] {
            let mut bytes = format!("*3\r\n${}\r\n", label.len()).into_bytes();
            bytes.extend_from_slice(label);
            bytes.extend_from_slice(b"\r\n$5\r\ntopic\r\n:1\r\n");
            let (kind, event) = parse_frame(mode, &bytes).unwrap();
            assert!(
                matches!(event, Event::Acknowledged { action: found, active: 1, .. } if found == action)
            );
            assert!(matches!(
                kind,
                PubSubFrameKind::Subscribed(_) | PubSubFrameKind::Unsubscribed(_)
            ));
        }
    }

    #[test]
    fn state_requires_ordered_acknowledgements_and_one_family() {
        let state = transition(
            State::Fresh,
            Event::Begin {
                mode: PubSubMode::Patterns,
                action: Action::Subscribe,
                acknowledgements: 2,
            },
            4,
        )
        .unwrap();
        assert!(
            transition(
                state,
                Event::Begin {
                    mode: PubSubMode::Channels,
                    action: Action::Subscribe,
                    acknowledgements: 1,
                },
                4,
            )
            .is_none()
        );
        let state = transition(
            state,
            Event::Acknowledged {
                mode: PubSubMode::Patterns,
                action: Action::Subscribe,
                active: 1,
            },
            4,
        )
        .unwrap();
        assert!(matches!(
            state,
            State::Selected {
                pending: Some(_),
                ..
            }
        ));
        let state = transition(
            state,
            Event::Acknowledged {
                mode: PubSubMode::Patterns,
                action: Action::Subscribe,
                active: 2,
            },
            4,
        )
        .unwrap();
        assert!(matches!(
            state,
            State::Selected {
                pending: None,
                active: 2,
                ..
            }
        ));
        assert!(
            transition(
                state,
                Event::Acknowledged {
                    mode: PubSubMode::Patterns,
                    action: Action::Subscribe,
                    active: 2,
                },
                4,
            )
            .is_none()
        );
    }

    #[test]
    fn command_size_refuses_oversized_binary_names() {
        assert!(command_size(9, &[b"too-long"], 7).is_err());
        assert!(command_size(9, &[b"topic"], 7).is_ok());
    }
}
