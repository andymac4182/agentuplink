use std::{error::Error, fmt, io};

use redis_transport::{
    Kind as TransportKind, Sent, Stage as TransportStage, TlsFailure, Violation,
};

/// The bounded operation boundary where a Redis authority connection failed.
/// These stages describe catalog call sites, not inferred backend causes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CatalogConnectionStage {
    ConnectionEstablishment,
    TlsSetup,
    Ping,
    PrimaryIdentity,
    AuthorityProfile,
    AuthorityIdentity,
}

impl CatalogConnectionStage {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::ConnectionEstablishment => "connection_establishment",
            Self::TlsSetup => "tls_setup",
            Self::Ping => "ping",
            Self::PrimaryIdentity => "primary_identity",
            Self::AuthorityProfile => "authority_profile",
            Self::AuthorityIdentity => "authority_identity",
        }
    }
}

/// A typed startup context around a [`CatalogError`].  Existing catalog
/// methods continue to return [`CatalogError`]; the relay's startup path uses
/// this wrapper so its bounded diagnostic can identify the explicit operation
/// boundary without retaining a URL, credential, or backend error string.
///
/// Its `Debug` and `Display` print only the stage, lane and failure class,
/// and it exposes no `source()`: the wrapped [`CatalogError`] may hold a
/// low-level transport error class, but diagnostics should use only this
/// wrapper's fixed stage, lane, and failure label.
pub struct CatalogConnectionError {
    stage: CatalogConnectionStage,
    lane: Option<CatalogConnectionLane>,
    failure: CatalogConnectionFailure,
    source: CatalogError,
}

/// Which authority connection failed while a catalog was being opened.  The
/// primary connection is opened first (and has no lane); the bounded
/// authorization and maintenance lanes follow it, numbered `1..=total`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CatalogConnectionLane {
    pub index: u8,
    pub total: u8,
}

/// A bounded class for the failure behind a [`CatalogConnectionError`].
///
/// The class is derived from typed transport kinds only (the transport stage,
/// I/O error kind, TLS failure variant, or the catalog's own fixed error
/// shape), never from backend or peer-supplied text, so it can be printed
/// without disclosing a URL, a credential, or a server message.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CatalogConnectionFailure {
    /// The bounded operation deadline elapsed.
    Timeout,
    /// The Redis host name did not resolve: the lookup failed or returned no
    /// address.
    Dns,
    /// The TCP connection was refused.
    Refused,
    /// The connection closed or failed at the transport layer.
    Io,
    /// The server's certificate was rejected (for example an unrelated CA
    /// or a name mismatch).
    TlsCertificate,
    /// The TLS peer sent an alert, for example refusing a missing or
    /// untrusted client certificate.
    TlsAlert,
    /// Any other TLS failure.
    Tls,
    /// Redis rejected the credentials (`AUTH` failure, `WRONGPASS`,
    /// `NOAUTH`).
    Auth,
    /// Redis refused the command for this ACL user (`NOPERM`).
    NoPerm,
    /// Redis answered with an error reply.
    Reply,
    /// Redis answered with a reply the catalog could not use (for example
    /// `INFO server` without a `run_id`).
    InvalidReply,
    /// A lane connected to a different Redis server run than the primary
    /// connection.
    RunIdConflict,
    /// The namespace has no deployment incarnation or no Redis run binding:
    /// it was never activated, or Redis came back without its data (M6-C65).
    Unbound,
    /// The namespace is bound to an earlier Redis server run: Redis
    /// restarted and nothing re-attested the namespace (M6-C65).
    RunChanged,
    /// The namespace is activated but `provision-catalog` has not run on it
    /// (M6-C34): `serve` refuses it so that a relay started between the two
    /// bootstrap commands cannot write anything that would make provisioning
    /// refuse the namespace.
    Unprovisioned,
    /// Redis restarted without the serving relay's last acknowledged
    /// continuity token: it came back from a copy older than that token (an
    /// earlier snapshot or backup, or a replica that had not received it), or
    /// a run already refused for this (M6-C65).  A copy that does hold the
    /// token is not caught: the token is no proof across failover or replica
    /// promotion.
    Continuity,
    /// A token re-binding was not attempted because the restarted Redis does
    /// not show `appendonly yes`, `appendfsync always` and
    /// `no-appendfsync-on-rewrite no` to `CONFIG GET`, or refused it (M6-C65).
    Persistence,
    /// The connection configuration was rejected before any exchange.
    Config,
    /// A catalog-level refusal (for example a missing or mismatched
    /// deployment incarnation).
    Catalog,
}

impl CatalogConnectionFailure {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Timeout => "timeout",
            Self::Dns => "dns",
            Self::Refused => "refused",
            Self::Io => "io",
            Self::TlsCertificate => "tls_certificate",
            Self::TlsAlert => "tls_alert",
            Self::Tls => "tls",
            Self::Auth => "auth",
            Self::NoPerm => "noperm",
            Self::Reply => "reply",
            Self::InvalidReply => "invalid_reply",
            Self::RunIdConflict => "run_id_conflict",
            Self::Unbound => "unbound",
            Self::RunChanged => "run_changed",
            Self::Unprovisioned => "unprovisioned",
            Self::Continuity => "continuity",
            Self::Persistence => "persistence",
            Self::Config => "config",
            Self::Catalog => "catalog",
        }
    }

    /// Classify a catalog error by its typed shape only.
    pub fn classify(error: &CatalogError) -> Self {
        match error {
            CatalogError::Database(error) => error.classification(),
            CatalogError::WriteOutcomeUnknown(UnknownWriteCause::ReplyTimeout) => Self::Timeout,
            CatalogError::WriteOutcomeUnknown(UnknownWriteCause::ConnectionLost) => Self::Io,
            CatalogError::WriteOutcomeUnknown(UnknownWriteCause::InvalidReply) => {
                Self::InvalidReply
            }
            CatalogError::InvalidInput(_) => Self::Config,
            CatalogError::Serialization(_) => Self::InvalidReply,
            CatalogError::Unauthorized => Self::Auth,
            CatalogError::Conflict(label) if *label == crate::redis::NAMESPACE_UNBOUND => {
                Self::Unbound
            }
            CatalogError::Conflict(label) if *label == crate::redis::RUN_BINDING_CHANGED => {
                Self::RunChanged
            }
            CatalogError::Conflict(label) if *label == crate::redis::NAMESPACE_UNPROVISIONED => {
                Self::Unprovisioned
            }
            CatalogError::Conflict(label) if *label == crate::redis::CONTINUITY_MISMATCH => {
                Self::Continuity
            }
            CatalogError::Conflict(label) if *label == crate::redis::PERSISTENCE_UNSOUND => {
                Self::Persistence
            }
            CatalogError::NotFound
            | CatalogError::Conflict(_)
            | CatalogError::OwnerBusy
            | CatalogError::StaleOwner
            | CatalogError::InvalidOwner
            | CatalogError::RevisionOverflow => Self::Catalog,
        }
    }

    /// Classify a Redis transport error by its typed fields only.
    ///
    /// This lets callers with a transport error that has not yet crossed the
    /// catalog boundary produce the same bounded startup diagnostic without
    /// exposing its peer supplied text.
    pub fn classify_transport(error: &redis_transport::Error) -> Self {
        if error.stage() == TransportStage::Resolve {
            return if error.timed_out() {
                Self::Timeout
            } else {
                Self::Dns
            };
        }
        CatalogDatabaseError::from_transport(error).classification()
    }
}

/// Bounded Redis failure information retained by [`CatalogError::Database`].
/// It stores no URL, command arguments, server message, or I/O error text.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CatalogDatabaseError {
    kind: CatalogDatabaseErrorKind,
    sent: Sent,
    code: Option<String>,
}

/// The non-secret portion of a Redis transport error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CatalogDatabaseErrorKind {
    TimedOut,
    Closed,
    Io(io::ErrorKind),
    Tls(TlsFailure),
    Protocol(Violation),
    TypeMismatch,
    Server,
    Refused,
    TooLarge,
}

impl CatalogDatabaseError {
    pub(crate) fn timeout() -> Self {
        Self {
            kind: CatalogDatabaseErrorKind::TimedOut,
            sent: Sent::No,
            code: None,
        }
    }

    pub(crate) fn connection_aborted() -> Self {
        Self::from(io::Error::from(io::ErrorKind::ConnectionAborted))
    }

    #[cfg(test)]
    fn test(kind: CatalogDatabaseErrorKind, sent: Sent, code: Option<&str>) -> Self {
        Self {
            kind,
            sent,
            code: code.map(str::to_owned),
        }
    }

    pub(crate) fn from_transport(error: &redis_transport::Error) -> Self {
        let sent = error.sent();
        let code = error
            .server()
            .and_then(|server| server.code())
            .map(str::to_owned);
        let kind = if error.is_conversion_error() {
            CatalogDatabaseErrorKind::TypeMismatch
        } else {
            match error.kind() {
                TransportKind::TimedOut => CatalogDatabaseErrorKind::TimedOut,
                TransportKind::Closed => CatalogDatabaseErrorKind::Closed,
                TransportKind::Io(kind) => CatalogDatabaseErrorKind::Io(*kind),
                TransportKind::Tls(kind) => CatalogDatabaseErrorKind::Tls(*kind),
                TransportKind::Protocol(kind) => CatalogDatabaseErrorKind::Protocol(*kind),
                TransportKind::Server(_) => CatalogDatabaseErrorKind::Server,
                TransportKind::Refused(_) => CatalogDatabaseErrorKind::Refused,
                TransportKind::TooLarge => CatalogDatabaseErrorKind::TooLarge,
            }
        };
        Self { kind, sent, code }
    }

    pub fn kind(&self) -> CatalogDatabaseErrorKind {
        self.kind
    }

    pub fn sent(&self) -> Sent {
        self.sent
    }

    pub fn code(&self) -> Option<&str> {
        self.code.as_deref()
    }

    pub fn is_timeout(&self) -> bool {
        self.kind == CatalogDatabaseErrorKind::TimedOut
    }

    pub fn is_io_error(&self) -> bool {
        matches!(self.kind, CatalogDatabaseErrorKind::Io(_))
    }

    pub fn is_connection_dropped(&self) -> bool {
        match self.kind {
            CatalogDatabaseErrorKind::Closed => true,
            CatalogDatabaseErrorKind::Io(kind) => matches!(
                kind,
                io::ErrorKind::UnexpectedEof
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::BrokenPipe
                    | io::ErrorKind::NotConnected
            ),
            _ => false,
        }
    }

    /// Whether Redis returned a wrong-type error or a decoded value did not
    /// match the caller's requested response type.
    pub fn is_type_error(&self) -> bool {
        self.kind == CatalogDatabaseErrorKind::TypeMismatch || self.code() == Some("WRONGTYPE")
    }

    pub(crate) fn is_protocol_failure(&self) -> bool {
        matches!(self.kind, CatalogDatabaseErrorKind::Protocol(_))
    }

    fn classification(&self) -> CatalogConnectionFailure {
        match self.kind {
            CatalogDatabaseErrorKind::TimedOut => CatalogConnectionFailure::Timeout,
            CatalogDatabaseErrorKind::Closed => CatalogConnectionFailure::Io,
            CatalogDatabaseErrorKind::Io(io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock) => {
                CatalogConnectionFailure::Timeout
            }
            CatalogDatabaseErrorKind::Io(io::ErrorKind::NotFound) => CatalogConnectionFailure::Dns,
            CatalogDatabaseErrorKind::Io(io::ErrorKind::ConnectionRefused) => {
                CatalogConnectionFailure::Refused
            }
            CatalogDatabaseErrorKind::Io(_) => CatalogConnectionFailure::Io,
            CatalogDatabaseErrorKind::Tls(TlsFailure::Certificate) => {
                CatalogConnectionFailure::TlsCertificate
            }
            CatalogDatabaseErrorKind::Tls(TlsFailure::Alert) => CatalogConnectionFailure::TlsAlert,
            CatalogDatabaseErrorKind::Tls(TlsFailure::Other) => CatalogConnectionFailure::Tls,
            CatalogDatabaseErrorKind::Protocol(_) => CatalogConnectionFailure::InvalidReply,
            CatalogDatabaseErrorKind::TypeMismatch => CatalogConnectionFailure::InvalidReply,
            CatalogDatabaseErrorKind::Server => match self.code() {
                Some("WRONGPASS" | "NOAUTH") => CatalogConnectionFailure::Auth,
                Some("NOPERM") => CatalogConnectionFailure::NoPerm,
                _ => CatalogConnectionFailure::Reply,
            },
            CatalogDatabaseErrorKind::Refused => CatalogConnectionFailure::Config,
            CatalogDatabaseErrorKind::TooLarge => CatalogConnectionFailure::InvalidReply,
        }
    }
}

impl From<redis_transport::Error> for CatalogDatabaseError {
    fn from(error: redis_transport::Error) -> Self {
        Self::from_transport(&error)
    }
}

impl From<io::Error> for CatalogDatabaseError {
    fn from(error: io::Error) -> Self {
        Self {
            kind: if error.kind() == io::ErrorKind::TimedOut {
                CatalogDatabaseErrorKind::TimedOut
            } else {
                CatalogDatabaseErrorKind::Io(error.kind())
            },
            sent: Sent::No,
            code: None,
        }
    }
}

impl fmt::Display for CatalogDatabaseError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "Redis authority failure ({:?})", self.kind)
    }
}

impl Error for CatalogDatabaseError {}

impl CatalogConnectionError {
    pub(crate) fn new(stage: CatalogConnectionStage, source: CatalogError) -> Self {
        Self {
            stage,
            lane: None,
            failure: CatalogConnectionFailure::classify(&source),
            source,
        }
    }

    /// Record a class the call site knows better than the error's shape,
    /// for example a lane on a different Redis server run.
    pub(crate) fn with_failure(mut self, failure: CatalogConnectionFailure) -> Self {
        self.failure = failure;
        self
    }

    pub(crate) fn with_lane(mut self, lane: CatalogConnectionLane) -> Self {
        self.lane = Some(lane);
        self
    }

    pub const fn stage(&self) -> CatalogConnectionStage {
        self.stage
    }

    /// The lane whose connection failed, or `None` for the primary
    /// connection and for failures outside connection setup.
    pub const fn lane(&self) -> Option<CatalogConnectionLane> {
        self.lane
    }

    /// The bounded failure class; see [`CatalogConnectionFailure`].
    pub const fn failure(&self) -> CatalogConnectionFailure {
        self.failure
    }

    pub fn into_catalog_error(self) -> CatalogError {
        self.source
    }
}

impl fmt::Debug for CatalogConnectionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CatalogConnectionError")
            .field("stage", &self.stage)
            .field("lane", &self.lane)
            .field("failure", &self.failure)
            .finish_non_exhaustive()
    }
}

impl fmt::Display for CatalogConnectionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "Redis catalog connection failed; stage={}",
            self.stage.as_str()
        )?;
        if let Some(lane) = self.lane {
            write!(formatter, " lane={}/{}", lane.index, lane.total)?;
        }
        write!(formatter, " class={}", self.failure.as_str())
    }
}

/// No `source()`: see the type's documentation.
impl Error for CatalogConnectionError {}

impl From<CatalogConnectionError> for CatalogError {
    fn from(error: CatalogConnectionError) -> Self {
        error.into_catalog_error()
    }
}

/// Why an owner-affecting write has no known outcome. These failures occur
/// only after the command was dispatched to the authority: the script may
/// have committed before its reply was lost, so the caller must neither
/// assume failure nor replay the write.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnknownWriteCause {
    /// The authority did not answer within the bounded operation deadline.
    ReplyTimeout,
    /// The connection was severed after dispatch, before a reply arrived.
    ConnectionLost,
    /// A dispatched group did not yield a trustworthy result for this owner.
    InvalidReply,
}

impl UnknownWriteCause {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::ReplyTimeout => "reply_timeout",
            Self::ConnectionLost => "connection_lost",
            Self::InvalidReply => "invalid_reply",
        }
    }
}

/// Errors returned by the durable catalog. User-facing handlers should map
/// these to bounded public codes; backend details are never included in a
/// response containing a bearer credential.
///
/// `Clone` lets one single-flight lane reconnect report its outcome to every
/// caller that waited on it (M6-C74).
#[derive(Clone, Debug)]
pub enum CatalogError {
    Database(CatalogDatabaseError),
    /// An owner-affecting write (`claim_owner`, `renew_owner`,
    /// `release_owner`) was dispatched but its reply was lost.  The write may
    /// have committed.  Callers keep the affected session unready until a
    /// fresh authoritative read confirms the owner state and never retry the
    /// write automatically.  A failure *before* dispatch keeps its definite
    /// shape (`Database`, `Conflict`, ...).
    WriteOutcomeUnknown(UnknownWriteCause),
    InvalidInput(&'static str),
    NotFound,
    Unauthorized,
    Conflict(&'static str),
    OwnerBusy,
    StaleOwner,
    InvalidOwner,
    RevisionOverflow,
    Serialization(String),
}

impl CatalogError {
    /// Whether an owner write was refused because the caller's node fence
    /// names a newer boot ([`crate::NODE_FENCED`], task row M6-C40).
    #[must_use]
    pub fn is_node_fenced(&self) -> bool {
        matches!(self, Self::Conflict(label) if *label == crate::NODE_FENCED)
    }

    /// Whether the authority gave no answer, so that a read may be repeated
    /// (T3C-67): no connection, a lost one, a reply that broke off (`Parse`, for
    /// which a lane gives its connection up too), no reply in time, or a Redis
    /// that is still loading its data.  A lane whose new Redis run is not proven
    /// yet lets its callers wait, and they time out.  Everything else is an
    /// answer or not understood, and a write whose reply was lost is neither:
    /// it may have been done.
    #[must_use]
    pub fn is_no_answer(&self) -> bool {
        let Self::Database(error) = self else {
            return false;
        };
        error.is_timeout()
            || error.is_io_error()
            || error.is_connection_dropped()
            || error.is_protocol_failure()
            || error.code() == Some("LOADING")
    }
}

impl fmt::Display for CatalogError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Database(_) => formatter.write_str("catalog database failure"),
            Self::WriteOutcomeUnknown(cause) => write!(
                formatter,
                "catalog write outcome unknown after dispatch ({})",
                cause.as_str()
            ),
            Self::InvalidInput(message) => write!(formatter, "invalid catalog input: {message}"),
            Self::NotFound => formatter.write_str("catalog record not found"),
            Self::Unauthorized => formatter.write_str("catalog authorization denied"),
            Self::Conflict(message) => write!(formatter, "catalog conflict: {message}"),
            Self::OwnerBusy => formatter.write_str("device owner is still live"),
            Self::StaleOwner => formatter.write_str("device owner token is stale"),
            Self::InvalidOwner => formatter.write_str("device owner token is invalid"),
            Self::RevisionOverflow => formatter.write_str("catalog revision exhausted"),
            Self::Serialization(message) => {
                write!(formatter, "catalog serialization failure: {message}")
            }
        }
    }
}

impl Error for CatalogError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Database(error) => Some(error),
            _ => None,
        }
    }
}

impl From<CatalogDatabaseError> for CatalogError {
    fn from(error: CatalogDatabaseError) -> Self {
        Self::Database(error)
    }
}

impl From<redis_transport::Error> for CatalogError {
    fn from(error: redis_transport::Error) -> Self {
        Self::Database(error.into())
    }
}

impl From<io::Error> for CatalogError {
    fn from(error: io::Error) -> Self {
        Self::Database(error.into())
    }
}

impl From<serde_json::Error> for CatalogError {
    fn from(error: serde_json::Error) -> Self {
        Self::Serialization(error.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::{
        CatalogConnectionError, CatalogConnectionFailure as Failure, CatalogConnectionLane,
        CatalogConnectionStage, CatalogDatabaseError, CatalogDatabaseErrorKind as Kind,
        CatalogError, UnknownWriteCause,
    };
    use redis_transport::{Sent, TlsFailure, Violation};
    use std::io;

    fn database(kind: Kind, code: Option<&str>) -> CatalogError {
        CatalogError::Database(CatalogDatabaseError::test(kind, Sent::Answered, code))
    }

    #[test]
    fn catalog_failure_classification_uses_only_typed_error_fields() {
        for (error, expected) in [
            (database(Kind::TimedOut, None), Failure::Timeout),
            (
                database(Kind::Io(io::ErrorKind::NotFound), None),
                Failure::Dns,
            ),
            (
                database(Kind::Io(io::ErrorKind::ConnectionRefused), None),
                Failure::Refused,
            ),
            (
                database(Kind::Tls(TlsFailure::Certificate), None),
                Failure::TlsCertificate,
            ),
            (
                database(Kind::Tls(TlsFailure::Alert), None),
                Failure::TlsAlert,
            ),
            (database(Kind::Tls(TlsFailure::Other), None), Failure::Tls),
            (
                database(Kind::Protocol(Violation::Framing), None),
                Failure::InvalidReply,
            ),
            (database(Kind::TypeMismatch, None), Failure::InvalidReply),
            (database(Kind::Server, Some("WRONGPASS")), Failure::Auth),
            (database(Kind::Server, Some("NOAUTH")), Failure::Auth),
            (database(Kind::Server, Some("NOPERM")), Failure::NoPerm),
            (database(Kind::Server, Some("WRONGTYPE")), Failure::Reply),
            (database(Kind::Server, Some("ERR")), Failure::Reply),
            (database(Kind::Refused, None), Failure::Config),
            (database(Kind::TooLarge, None), Failure::InvalidReply),
        ] {
            assert_eq!(Failure::classify(&error), expected, "{error}");
        }
        assert_eq!(
            Failure::classify(&CatalogError::WriteOutcomeUnknown(
                UnknownWriteCause::ReplyTimeout
            )),
            Failure::Timeout
        );
        assert_eq!(
            Failure::classify(&CatalogError::InvalidInput("redis URL")),
            Failure::Config
        );
        assert_eq!(
            Failure::classify(&CatalogError::Conflict("active deployment incarnation")),
            Failure::Catalog
        );
    }

    #[test]
    fn only_no_answer_shapes_are_repeatable() {
        for error in [
            database(Kind::TimedOut, None),
            database(Kind::Closed, None),
            database(Kind::Io(io::ErrorKind::ConnectionReset), None),
            database(Kind::Io(io::ErrorKind::BrokenPipe), None),
            database(Kind::Protocol(Violation::Framing), None),
            database(Kind::Server, Some("LOADING")),
        ] {
            assert!(error.is_no_answer(), "{error}");
        }
        for error in [
            database(Kind::Tls(TlsFailure::Other), None),
            database(Kind::TypeMismatch, None),
            database(Kind::Server, Some("NOAUTH")),
            database(Kind::Server, Some("NOPERM")),
            database(Kind::Server, Some("WRONGTYPE")),
            database(Kind::Server, Some("ERR")),
            CatalogError::Conflict(crate::redis::RUN_BINDING_CHANGED),
            CatalogError::Conflict(crate::redis::CONTINUITY_MISMATCH),
            CatalogError::Conflict(crate::redis::PERSISTENCE_UNSOUND),
            CatalogError::Conflict(crate::redis::NAMESPACE_UNBOUND),
            CatalogError::WriteOutcomeUnknown(UnknownWriteCause::ReplyTimeout),
            CatalogError::WriteOutcomeUnknown(UnknownWriteCause::ConnectionLost),
            CatalogError::StaleOwner,
            CatalogError::Unauthorized,
            CatalogError::Serialization("reply".into()),
        ] {
            assert!(!error.is_no_answer(), "{error}");
        }
    }

    #[test]
    fn connection_diagnostics_do_not_retain_peer_text() {
        let error = CatalogConnectionError::new(
            CatalogConnectionStage::Ping,
            database(Kind::Server, Some("ERR")),
        )
        .with_lane(CatalogConnectionLane { index: 2, total: 6 });
        for shown in [
            format!("{error:?}"),
            format!("{error:#?}"),
            error.to_string(),
        ] {
            assert!(!shown.contains("redis.example"), "{shown}");
            assert!(!shown.contains("m6c74-synthetic-pass"), "{shown}");
        }
        assert!(std::error::Error::source(&error).is_none());
        assert_eq!(
            error.to_string(),
            format!(
                "Redis catalog connection failed; stage=ping lane=2/6 class={}",
                error.failure().as_str()
            )
        );
    }

    #[test]
    fn run_binding_refusals_keep_their_classes() {
        for (label, class) in [
            (crate::redis::NAMESPACE_UNBOUND, Failure::Unbound),
            (crate::redis::RUN_BINDING_CHANGED, Failure::RunChanged),
            (crate::redis::CONTINUITY_MISMATCH, Failure::Continuity),
            (crate::redis::PERSISTENCE_UNSOUND, Failure::Persistence),
            ("active deployment incarnation", Failure::Catalog),
            ("Redis server run id", Failure::Catalog),
        ] {
            assert_eq!(
                Failure::classify(&CatalogError::Conflict(label)),
                class,
                "{label}"
            );
        }
    }

    #[test]
    fn public_database_error_compatibility_methods_are_bounded() {
        let io = CatalogDatabaseError::from(io::Error::from(io::ErrorKind::TimedOut));
        assert!(io.is_timeout());
        assert!(!io.is_io_error());
        let wrong_type =
            CatalogDatabaseError::test(Kind::Server, Sent::Answered, Some("WRONGTYPE"));
        assert!(wrong_type.is_type_error());
        assert_eq!(wrong_type.code(), Some("WRONGTYPE"));
    }

    #[test]
    fn failure_class_names_are_distinct_fixed_words() {
        let all = [
            Failure::Timeout,
            Failure::Dns,
            Failure::Refused,
            Failure::Io,
            Failure::TlsCertificate,
            Failure::TlsAlert,
            Failure::Tls,
            Failure::Auth,
            Failure::NoPerm,
            Failure::Reply,
            Failure::InvalidReply,
            Failure::RunIdConflict,
            Failure::Unbound,
            Failure::RunChanged,
            Failure::Continuity,
            Failure::Persistence,
            Failure::Config,
            Failure::Catalog,
        ];
        let names: std::collections::BTreeSet<_> = all.iter().map(Failure::as_str).collect();
        assert_eq!(names.len(), all.len());
        assert!(names.iter().all(|name| {
            name.bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte == b'_')
        }));
    }
}
