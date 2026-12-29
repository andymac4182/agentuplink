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

use state::{Action, Event, FrameKind, State, command_name, frame_kind, transition};
pub use state::{PubSubFamily, PubSubMode};

/// Bounds each subscription request and each message read from Redis.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PubSubConfig {
    /// Maximum total distinct subscriptions across all families on this socket.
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
    last_ack_count: usize,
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
            last_ack_count: 0,
        }
    }
}

impl<S, I> PubSub<S, I> {
    /// The identity established by the factory's endpoint check.
    #[must_use]
    pub fn identity(&self) -> &I {
        &self.identity
    }

    /// The count from the most recent acknowledgement, with Redis's
    /// family-specific wire semantics. It is zero before an acknowledgement
    /// and after the connection is closed.
    #[must_use]
    pub fn active_subscriptions(&self) -> usize {
        match &self.state {
            State::Selected { .. } => self.last_ack_count,
            State::Fresh | State::Closed => 0,
        }
    }

    /// Active distinct subscriptions as `(channels, patterns, shards)`.
    #[must_use]
    pub fn active_subscriptions_by_mode(&self) -> (usize, usize, usize) {
        match &self.state {
            State::Selected { active, .. } => {
                let counts = active.counts();
                (counts.channels, counts.patterns, counts.shards)
            }
            State::Fresh | State::Closed => (0, 0, 0),
        }
    }

    /// Send a `SUBSCRIBE`, `PSUBSCRIBE` or `SSUBSCRIBE` command.
    ///
    /// The command is bounded before encoding. Acknowledgements are read by
    /// `next`; messages may arrive between acknowledgements. Any of the three
    /// families can be added after the previous command's acknowledgements
    /// have all been pulled.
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
    /// the named subscriptions. An empty list sends Redis's actual no-argument
    /// command, which unsubscribes that family or returns its null-name ack.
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
        match &self.state {
            State::Selected { .. } => {}
            State::Fresh => {
                return Err(Error::unsent(
                    Kind::Refused("Pub/Sub must be started before reading"),
                    Stage::Check,
                ));
            }
            State::Closed => return Err(Error::unsent(Kind::Closed, Stage::Reply)),
        }
        let previous = std::mem::replace(&mut self.state, State::Closed);
        let mut line = self.take_line()?;
        let bytes = line.read_stream_reply(deadline).await?;
        let (kind, event) = parse_frame(&bytes)?;
        let last_ack_count = match &event {
            Event::Acknowledged { count, .. } => Some(*count),
            Event::Message { .. } | Event::Begin { .. } | Event::Failed => None,
        };
        self.state = transition(previous, event, self.config.max_subscriptions)
            .ok_or_else(protocol_error)?;
        if let Some(count) = last_ack_count {
            self.last_ack_count = count;
        }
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
        if action == Action::Subscribe && subjects.is_empty() {
            return Err(Error::unsent(
                Kind::Refused("Pub/Sub subscribe requires explicit subjects"),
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
            family: mode,
            action,
            targets: subjects.iter().map(|subject| subject.to_vec()).collect(),
        };
        let Some(next) = transition(self.state.clone(), event, self.config.max_subscriptions)
        else {
            return Err(Error::unsent(
                Kind::Refused("Pub/Sub acknowledgement sequence or subscription bound is invalid"),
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
        let state = std::mem::replace(&mut self.state, State::Closed);
        self.state = transition(state, Event::Failed, self.config.max_subscriptions)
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

fn parse_frame(bytes: &[u8]) -> Result<(PubSubFrameKind, Event), Error> {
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
    let Some((family, frame)) = frame_kind(label) else {
        return Err(protocol_error());
    };
    let (public, event) = match frame {
        FrameKind::Subscribed => {
            let Some(Value::Bulk(target)) = fields.next() else {
                return Err(protocol_error());
            };
            let Some(Value::Integer(count)) = fields.next() else {
                return Err(protocol_error());
            };
            let count = usize::try_from(count).map_err(|_| protocol_error())?;
            (
                PubSubFrameKind::Subscribed(family),
                Event::Acknowledged {
                    family,
                    action: Action::Subscribe,
                    target: Some(target.to_vec()),
                    count,
                },
            )
        }
        FrameKind::Unsubscribed => {
            let target = match fields.next() {
                Some(Value::Bulk(target)) => Some(target.to_vec()),
                Some(Value::Null) => None,
                _ => return Err(protocol_error()),
            };
            let Some(Value::Integer(count)) = fields.next() else {
                return Err(protocol_error());
            };
            let count = usize::try_from(count).map_err(|_| protocol_error())?;
            (
                PubSubFrameKind::Unsubscribed(family),
                Event::Acknowledged {
                    family,
                    action: Action::Unsubscribe,
                    target,
                    count,
                },
            )
        }
        FrameKind::Message => {
            let fields_ok = match family {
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
            (PubSubFrameKind::Message(family), Event::Message { family })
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
    fn classifier_recognizes_all_families_independently() {
        for (label, family, kind) in [
            (
                b"subscribe".as_slice(),
                PubSubMode::Channels,
                FrameKind::Subscribed,
            ),
            (
                b"unsubscribe".as_slice(),
                PubSubMode::Channels,
                FrameKind::Unsubscribed,
            ),
            (
                b"message".as_slice(),
                PubSubMode::Channels,
                FrameKind::Message,
            ),
            (
                b"psubscribe".as_slice(),
                PubSubMode::Patterns,
                FrameKind::Subscribed,
            ),
            (
                b"punsubscribe".as_slice(),
                PubSubMode::Patterns,
                FrameKind::Unsubscribed,
            ),
            (
                b"pmessage".as_slice(),
                PubSubMode::Patterns,
                FrameKind::Message,
            ),
            (
                b"ssubscribe".as_slice(),
                PubSubMode::Shards,
                FrameKind::Subscribed,
            ),
            (
                b"sunsubscribe".as_slice(),
                PubSubMode::Shards,
                FrameKind::Unsubscribed,
            ),
            (
                b"smessage".as_slice(),
                PubSubMode::Shards,
                FrameKind::Message,
            ),
        ] {
            assert_eq!(frame_kind(label), Some((family, kind)));
        }
        assert_eq!(frame_kind(b"invalidate"), None);
    }

    #[test]
    fn parser_checks_each_message_shape_and_empty_family_ack() {
        let channel = b"*3\r\n$7\r\nmessage\r\n$5\r\ntopic\r\n$0\r\n\r\n";
        assert!(matches!(
            parse_frame(channel),
            Ok((
                PubSubFrameKind::Message(PubSubMode::Channels),
                Event::Message { .. }
            ))
        ));
        let pattern = b"*4\r\n$8\r\npmessage\r\n$3\r\na:*\r\n$5\r\ntopic\r\n$3\r\nmsg\r\n";
        assert!(parse_frame(pattern).is_ok());
        let shard = b"*3\r\n$8\r\nsmessage\r\n$5\r\ntopic\r\n$3\r\nmsg\r\n";
        assert!(parse_frame(shard).is_ok());
        let null_ack = b"*3\r\n$11\r\nunsubscribe\r\n$-1\r\n:0\r\n";
        assert!(matches!(
            parse_frame(null_ack),
            Ok((
                PubSubFrameKind::Unsubscribed(PubSubMode::Channels),
                Event::Acknowledged {
                    target: None,
                    count: 0,
                    ..
                }
            ))
        ));
    }

    #[test]
    fn parser_preserves_each_ack_family_and_operation() {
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
            let (kind, event) = parse_frame(&bytes).unwrap();
            assert_eq!(
                kind,
                match action {
                    Action::Subscribe => PubSubFrameKind::Subscribed(mode),
                    Action::Unsubscribe => PubSubFrameKind::Unsubscribed(mode),
                }
            );
            assert!(
                matches!(event, Event::Acknowledged { family, action: found, count: 1, target: Some(_)} if family == mode && found == action)
            );
        }
    }

    #[test]
    fn command_size_refuses_oversized_binary_names() {
        assert!(command_size(9, &[b"too-long"], 7).is_err());
        assert!(command_size(9, &[b"topic"], 7).is_ok());
    }
}
