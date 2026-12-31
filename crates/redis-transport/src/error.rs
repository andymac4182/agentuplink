//! What went wrong, how far the command had come, and nothing secret.

use tokio_rustls::rustls;

/// The line of an error that Redis answered with, read where it lies.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ErrorLine<'a> {
    text: &'a [u8],
}

impl<'a> ErrorLine<'a> {
    pub(crate) fn new(text: &'a [u8]) -> Self {
        Self { text }
    }

    /// The code it starts with, such as `NOSCRIPT` or `WRONGTYPE`: at most 32
    /// capital letters, digits and underscores.  `None` if it has none.
    #[must_use]
    pub fn code(self) -> Option<&'a str> {
        let code = self.text.split(|byte| *byte == b' ').next()?;
        let fits = |byte: &u8| matches!(byte, b'A'..=b'Z' | b'0'..=b'9' | b'_');
        if code.is_empty() || code.len() > 32 || !code.iter().all(fits) {
            return None;
        }
        std::str::from_utf8(code).ok()
    }

    /// Redis's own words.  They can repeat parts of the command, a key or a
    /// script's line for example, so they are for a decision and not for a
    /// log.  Neither `Debug` nor `Display` of anything here shows them.
    #[must_use]
    pub fn text(self) -> &'a [u8] {
        self.text
    }
}

impl std::fmt::Debug for ErrorLine<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "Error({})", self.code().unwrap_or("other"))
    }
}

/// [`ErrorLine`], kept.
#[derive(Clone, PartialEq, Eq)]
pub struct ServerError {
    text: Box<[u8]>,
}

impl ServerError {
    #[must_use]
    pub fn line(&self) -> ErrorLine<'_> {
        ErrorLine::new(&self.text)
    }

    #[must_use]
    pub fn code(&self) -> Option<&str> {
        self.line().code()
    }
}

impl From<ErrorLine<'_>> for ServerError {
    fn from(line: ErrorLine<'_>) -> Self {
        Self {
            text: line.text.into(),
        }
    }
}

impl std::fmt::Debug for ServerError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.line().fmt(formatter)
    }
}

/// Whether a command had left when it failed.  Decided at one point, the
/// hand-over to the connection, and never guessed afterwards.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sent {
    /// No byte of it left, and none will.
    No,
    /// It was handed to the connection and no whole answer came.  It may
    /// have run.  This crate does not send it again.
    Unknown,
    /// Redis answered with an error, which was read whole.  A script can have
    /// written before it failed.
    Answered,
}

/// How far the work had come. More stages may be added for new RESP2 modes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Stage {
    /// Before anything was tried.
    Check,
    /// Waiting for room, or behind other commands.
    Queue,
    /// Waiting for a connection of its own.
    Lease,
    Resolve,
    Connect,
    Tls,
    /// `AUTH`, `SELECT` and what else a connection needs first.
    Setup,
    /// The caller's own check of a new connection, after so many of its
    /// commands had their answers.
    Verify(u8),
    /// A one-shot SYNC or PSYNC handshake on an exclusive connection.
    ReplicationHandshake,
    /// Reading the opaque RDB snapshot bytes of a full synchronization.
    ReplicationSnapshot,
    /// Pulling opaque RESP2 replication-stream bytes after the snapshot.
    ReplicationStream,
    /// On its way, or waiting for its answer.
    Reply,
}

/// How an answer broke RESP2 or a limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Violation {
    /// A marker or a number that RESP2 does not have.
    Syntax,
    /// A line or a value that does not end where it says.
    Framing,
    /// More than the limits allow.
    Limit,
    /// Bytes that no command asked for.
    Unasked,
}

/// Why TLS failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsFailure {
    /// The server's certificate is not good for this host or not signed by
    /// anybody known.
    Certificate,
    /// The server sent an alert, for example because it wants another
    /// certificate from here.  With TLS 1.3 that comes after the handshake.
    Alert,
    Other,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Kind {
    /// This crate or the caller's own check said no.  The text is fixed.
    Refused(&'static str),
    /// Too large for the limits, before anything was copied.
    TooLarge,
    /// The deadline passed, or Redis was silent for too long.
    TimedOut,
    /// The connection is closed.
    Closed,
    Io(std::io::ErrorKind),
    /// TLS failed, in the handshake or after it.
    Tls(TlsFailure),
    /// The answer could not be read, so the connection is given up.
    Protocol(Violation),
    Server(ServerError),
}

#[derive(Clone, PartialEq, Eq)]
pub struct Error {
    kind: Kind,
    stage: Stage,
    sent: Sent,
    /// Fully read replies of a pipeline whose later answers never came.
    completed: u16,
    /// The wire reply was complete but did not have the requested Rust type.
    conversion_error: bool,
}

/// What an error of the stream says, TLS's own errors by their kind.
pub(crate) fn broken(error: &std::io::Error) -> Kind {
    let inner = error.get_ref();
    if let Some(tls) = inner.and_then(|inner| inner.downcast_ref::<rustls::Error>()) {
        return Kind::Tls(match tls {
            rustls::Error::InvalidCertificate(_) => TlsFailure::Certificate,
            rustls::Error::AlertReceived(_) => TlsFailure::Alert,
            _ => TlsFailure::Other,
        });
    }
    match error.kind() {
        std::io::ErrorKind::UnexpectedEof => Kind::Closed,
        kind => Kind::Io(kind),
    }
}

impl Error {
    pub(crate) fn new(kind: Kind, stage: Stage, sent: Sent) -> Self {
        Self {
            kind,
            stage,
            sent,
            completed: 0,
            conversion_error: false,
        }
    }

    pub(crate) fn unsent(kind: Kind, stage: Stage) -> Self {
        Self::new(kind, stage, Sent::No)
    }

    pub(crate) fn unanswered(kind: Kind) -> Self {
        Self::new(kind, Stage::Reply, Sent::Unknown)
    }

    pub(crate) fn answered(line: ErrorLine<'_>) -> Self {
        Self::new(Kind::Server(line.into()), Stage::Reply, Sent::Answered)
    }

    pub(crate) fn at(self, stage: Stage) -> Self {
        Self { stage, ..self }
    }

    pub(crate) fn with_completed(self, completed: usize) -> Self {
        Self {
            completed: u16::try_from(completed).unwrap_or(u16::MAX),
            ..self
        }
    }

    /// For a caller's check of a new connection that says no.
    #[must_use]
    pub fn refused(why: &'static str) -> Self {
        Self::unsent(Kind::Refused(why), Stage::Verify(0))
    }

    /// A complete Redis reply could not be decoded into the requested type.
    /// The command answered, so callers must not treat this as an unsent
    /// mutation or retry it as one.
    pub(crate) fn conversion(why: &'static str) -> Self {
        Self {
            kind: Kind::Refused(why),
            stage: Stage::Reply,
            sent: Sent::Answered,
            completed: 0,
            conversion_error: true,
        }
    }

    /// Whether a complete, valid RESP reply failed the requested type or
    /// shape conversion.
    #[must_use]
    pub fn is_conversion_error(&self) -> bool {
        self.conversion_error
    }

    #[must_use]
    pub fn kind(&self) -> &Kind {
        &self.kind
    }

    #[must_use]
    pub fn stage(&self) -> Stage {
        self.stage
    }

    #[must_use]
    pub fn sent(&self) -> Sent {
        self.sent
    }

    /// How many replies of this request were read whole before it failed.
    /// Later commands of the same pipeline may still have run.
    #[must_use]
    pub fn completed(&self) -> usize {
        usize::from(self.completed)
    }

    #[must_use]
    pub fn timed_out(&self) -> bool {
        self.kind == Kind::TimedOut
    }

    /// The error Redis answered with, if it is one.
    #[must_use]
    pub fn server(&self) -> Option<&ServerError> {
        match &self.kind {
            Kind::Server(error) => Some(error),
            _ => None,
        }
    }

    /// Whether Redis said that it does not have the script, so nothing ran.
    ///
    /// Only a complete top-level error reply qualifies. Nested errors, other
    /// codes, partial replies and unknown outcomes do not.
    pub(crate) fn is_noscript(&self) -> bool {
        self.sent == Sent::Answered && self.server().and_then(ServerError::code) == Some("NOSCRIPT")
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.kind {
            Kind::Refused(why) => formatter.write_str(why)?,
            Kind::TooLarge => formatter.write_str("too large")?,
            Kind::TimedOut => formatter.write_str("timed out")?,
            Kind::Closed => formatter.write_str("connection closed")?,
            Kind::Io(kind) => write!(formatter, "{kind}")?,
            Kind::Tls(why) => write!(formatter, "TLS failed ({why:?})")?,
            Kind::Protocol(violation) => write!(formatter, "unreadable answer ({violation:?})")?,
            Kind::Server(error) => {
                write!(
                    formatter,
                    "Redis answered {}",
                    error.code().unwrap_or("an error")
                )?;
            }
        }
        let sent = match self.sent {
            Sent::No => "not sent",
            Sent::Unknown => "outcome unknown",
            Sent::Answered => "answered",
        };
        write!(formatter, " at {:?}, {sent}", self.stage)
    }
}

impl std::fmt::Debug for Error {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "Error({self})")
    }
}

impl std::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_code_is_a_short_word_in_capitals() {
        for (text, code) in [
            ("NOSCRIPT No matching script", Some("NOSCRIPT")),
            ("ERR", Some("ERR")),
            ("Err lower", None),
            (" ERR", None),
            ("", None),
            ("THIS_CODE_HAS_MORE_THAN_32_LETTERS x", None),
        ] {
            assert_eq!(ErrorLine::new(text.as_bytes()).code(), code, "{text}");
        }
    }

    #[test]
    fn an_error_shows_where_and_whether_it_left_and_nothing_secret() {
        let server = Error::answered(ErrorLine::new(b"WRONGTYPE at secret"));
        for shown in [format!("{server}"), format!("{server:?}")] {
            assert!(shown.contains("WRONGTYPE") && shown.contains("answered"));
            assert!(!shown.contains("secret"), "{shown}");
        }
        let lost = Error::unanswered(Kind::Closed).to_string();
        assert_eq!(lost, "connection closed at Reply, outcome unknown");
    }
}
