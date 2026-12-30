//! New connections: found, encrypted, logged in and checked by the caller.
//!
//! Whether a server is the right one is its user's to say, on the very
//! connection that is used afterwards.  There is no way to a [`Shared`] or a
//! leased connection around that check.

use std::{
    future::Future,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpStream, lookup_host},
    time::{Instant, timeout_at},
};
use tokio_rustls::{
    TlsConnector,
    client::TlsStream,
    rustls::{ClientConfig, pki_types::ServerName},
};

use crate::{
    error::{Error, Kind, Sent, Stage, Violation, broken},
    line::Line,
    replication::{ReplicationLimits, ReplicationRequest, ReplicationSession, start},
    reply::{ReplyLimits, Value},
    request::{Place, Reply, Request},
    shared::{Shared, SharedConfig},
};

/// Opens a stream to one server, encrypted if it should be.
pub trait Dial: Send + Sync + 'static {
    type Stream: AsyncRead + AsyncWrite + Send + Unpin + 'static;

    fn dial(&self, deadline: Instant) -> impl Future<Output = Result<Self::Stream, Error>> + Send;
}

/// Says whether a new connection leads to the right server, and what it is.
///
/// What it returns goes with the connection.  To say no, it returns
/// [`Error::refused`].
pub trait Verify: Send + Sync + 'static {
    type Identity: Send + Sync + 'static;

    fn verify(
        &self,
        connection: &mut Fresh<'_>,
    ) -> impl Future<Output = Result<Self::Identity, Error>> + Send;
}

/// A connection that is logged in and not yet checked.
pub struct Fresh<'a> {
    line: &'a mut (dyn Ask + Send),
    deadline: Instant,
    step: Duration,
    answered: u8,
}

/// Hides the stream from [`Verify`].
trait Ask {
    fn ask<'a>(
        &'a mut self,
        request: Request,
        place: Place,
        deadline: Instant,
    ) -> Pin<Box<dyn Future<Output = Result<Reply, Error>> + Send + 'a>>;
}

impl<S: AsyncRead + AsyncWrite + Send + Unpin> Ask for Line<S> {
    fn ask<'a>(
        &'a mut self,
        request: Request,
        place: Place,
        deadline: Instant,
    ) -> Pin<Box<dyn Future<Output = Result<Reply, Error>> + Send + 'a>> {
        Box::pin(self.run(request, place, deadline, Stage::Verify(0)))
    }
}

impl Fresh<'_> {
    /// Run a command that is safe on any connection while checking this one.
    ///
    /// Commands that alter the connection belong in [`Self::setup`].
    pub async fn run(&mut self, request: Request) -> Result<Reply, Error> {
        let deadline = self.deadline.min(Instant::now() + self.step);
        let reply = self.line.ask(request, Place::Shared, deadline).await?;
        self.answered = self.answered.saturating_add(1);
        Ok(reply)
    }

    /// Configure this fresh connection before it becomes shared or leased.
    ///
    /// A request must include a command classified as connection setup, and
    /// no command in it may be leased or refused. The same connection is used
    /// after verification; setup commands cannot be run through [`Shared`] or
    /// [`crate::Leased`].
    pub async fn setup(&mut self, request: Request) -> Result<Reply, Error> {
        if request.place() != Place::Setup {
            return Err(Error::refused("the request is not for connection setup"));
        }
        let deadline = self.deadline.min(Instant::now() + self.step);
        let reply = self.line.ask(request, Place::Setup, deadline).await?;
        self.answered = self.answered.saturating_add(1);
        Ok(reply)
    }
}

/// Who logs in, and which database.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Login {
    /// Without a user, the password is that of the default user.
    pub user: Option<String>,
    pub password: Option<String>,
    pub database: u32,
}

/// Shows whether there is a password and never which.
impl std::fmt::Debug for Login {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Login")
            .field("user", &self.user.is_some())
            .field("password", &self.password.is_some())
            .field("database", &self.database)
            .finish()
    }
}

/// How long a new connection may take.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnectConfig {
    /// From the name lookup to the end of the check.
    pub budget: Duration,
    /// Each answer on the way.
    pub step: Duration,
    /// Each answer before the connection is in use.
    pub reply: ReplyLimits,
}

impl Default for ConnectConfig {
    fn default() -> Self {
        Self {
            budget: Duration::from_secs(10),
            step: Duration::from_secs(2),
            reply: ReplyLimits {
                bytes: 1024 * 1024,
                ..ReplyLimits::default()
            },
        }
    }
}

/// Makes connections to one server that its user has checked.
pub struct Factory<V, D = Endpoint> {
    dial: D,
    login: Login,
    verify: V,
    config: ConnectConfig,
    made: AtomicU64,
}

impl<V: Verify, D: Dial> Factory<V, D> {
    #[must_use]
    pub fn new(dial: D, login: Login, verify: V, config: ConnectConfig) -> Self {
        Self {
            dial,
            login,
            verify,
            config,
            made: AtomicU64::new(0),
        }
    }

    /// One new connection, within the budget and before `deadline`.  Nothing
    /// is tried twice: when to try again is the caller's to decide.
    pub async fn connect(
        &self,
        deadline: Instant,
    ) -> Result<Verified<D::Stream, V::Identity>, Error> {
        self.connect_with_verification_budget(deadline, Duration::ZERO)
            .await
    }

    /// As in [Self::connect], with extra time after login for verification.
    /// The caller's absolute deadline and each step limit still apply.
    pub async fn connect_with_verification_budget(
        &self,
        limit: Instant,
        extra: Duration,
    ) -> Result<Verified<D::Stream, V::Identity>, Error> {
        let deadline = limit.min(Instant::now() + self.config.budget);
        let stream = self.dial.dial(deadline).await?;
        let mut line = Line::new(stream, self.config.reply);
        let step = || deadline.min(Instant::now() + self.config.step);
        if let Some(request) = self.login.request() {
            let reply = line
                .run(request, Place::Setup, step(), Stage::Setup)
                .await?;
            for value in reply.values() {
                if let Value::Error(error) = value {
                    return Err(Error::answered(error).at(Stage::Setup));
                }
            }
        }
        let deadline = limit.min(deadline + extra);
        let mut fresh = Fresh {
            line: &mut line,
            deadline,
            step: self.config.step,
            answered: 0,
        };
        let identity = timeout_at(deadline, self.verify.verify(&mut fresh))
            .await
            .unwrap_or_else(|_| Err(Error::unanswered(Kind::TimedOut)))
            .map_err(|error| error.at(Stage::Verify(fresh.answered)))?;
        if !line.is_clean() {
            // The check left an answer behind and said yes all the same.
            return Err(Error::refused("the check did not read its answers"));
        }
        Ok(Verified {
            line,
            identity,
            generation: self.made.fetch_add(1, Ordering::Relaxed) + 1,
        })
    }
}

impl<V, D> std::fmt::Debug for Factory<V, D> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Factory")
            .field("login", &self.login)
            .field("made", &self.made)
            .finish_non_exhaustive()
    }
}

/// A connection that passed its check, before its first use.
pub struct Verified<S, I> {
    pub(crate) line: Line<S>,
    pub(crate) identity: I,
    generation: u64,
}

impl<S, I> Verified<S, I> {
    /// What the check returned.
    #[must_use]
    pub fn identity(&self) -> &I {
        &self.identity
    }

    /// The how manieth connection of its factory it is, from one.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin, I> Verified<S, I> {
    /// Send RESP2 `QUIT` on this exclusive connection and close it.
    ///
    /// Success requires Redis to acknowledge with `+OK`. Failure, timeout
    /// and cancellation also retire the socket. The command is sent once.
    pub async fn quit(self, deadline: Instant) -> Result<(), Error> {
        self.end(End::Quit, deadline).await
    }

    /// Send RESP2 `RESET` on this exclusive connection and close it.
    ///
    /// Success requires Redis to acknowledge with `+RESET`. RESET can clear
    /// authentication and the selected database, so the old verification
    /// cannot authorize any subsequent use. A new connection must pass its
    /// factory's login and verification again.
    pub async fn reset(self, deadline: Instant) -> Result<(), Error> {
        self.end(End::Reset, deadline).await
    }

    /// Send one [SHUTDOWN](https://redis.io/docs/latest/commands/shutdown/)
    /// or SHUTDOWN ABORT and retire this connection on every path.
    ///
    /// A normal stop has no acknowledgement. Connection loss after dispatch
    /// gives [`ShutdownOutcome::Unconfirmed`](crate::ShutdownOutcome::Unconfirmed), even if the server did stop.
    /// Check the server independently before making a recovery decision.
    /// A complete Redis error stays answered. No command is retried.
    pub async fn shutdown(
        mut self,
        command: crate::Shutdown,
        deadline: Instant,
    ) -> Result<crate::ShutdownOutcome, Error> {
        use crate::mode_contract::{Shutdown, ShutdownSave, ShutdownSignal, shutdown_outcome};

        let mut request = Request::new("SHUTDOWN");
        match command {
            Shutdown::Abort => request = request.arg("ABORT"),
            Shutdown::Stop { save, now, force } => {
                request = match save {
                    ShutdownSave::ServerDefault => request,
                    ShutdownSave::Save => request.arg("SAVE"),
                    ShutdownSave::NoSave => request.arg("NOSAVE"),
                };
                if now {
                    request = request.arg("NOW");
                }
                if force {
                    request = request.arg("FORCE");
                }
            }
        }
        let result = self
            .line
            .run(request, Place::Refused, deadline, Stage::Reply)
            .await;
        let signal = match &result {
            Ok(reply) if matches!(reply.value(), Value::Status(b"OK")) => ShutdownSignal::Ok,
            Err(error) if error.sent() == Sent::Unknown && matches!(error.kind(), Kind::Closed) => {
                ShutdownSignal::ClosedAfterDispatch
            }
            _ => ShutdownSignal::Other,
        };
        shutdown_outcome(command, signal).ok_or_else(|| {
            result.err().unwrap_or_else(|| {
                Error::new(
                    Kind::Protocol(Violation::Framing),
                    Stage::Reply,
                    Sent::Unknown,
                )
            })
        })
    }

    async fn end(mut self, command: End, deadline: Instant) -> Result<(), Error> {
        let (verb, status) = match command {
            End::Quit => ("QUIT", b"OK".as_slice()),
            End::Reset => ("RESET", b"RESET".as_slice()),
        };
        // Only the fixed terminal command chosen above bypasses the place check.
        // This method owns the line until it drops, even if canceled.
        let reply = self
            .line
            .run(Request::new(verb), Place::Refused, deadline, Stage::Reply)
            .await?;
        if matches!(reply.value(), Value::Status(actual) if actual == status) {
            Ok(())
        } else {
            Err(Error::new(
                Kind::Protocol(Violation::Framing),
                Stage::Reply,
                Sent::Unknown,
            ))
        }
    }
}

enum End {
    Quit,
    Reset,
}

impl<S, I> Verified<S, I>
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    I: Send + Sync + 'static,
{
    /// Start Redis replication on this verified connection, consuming it.
    ///
    /// The complete REPLCONF/PSYNC-or-SYNC exchange and any required snapshot
    /// preamble use `deadline` as one absolute deadline. The returned session
    /// is exclusive: it cannot be converted into a shared or leased lane.
    /// Dropping this future or cancelling a pull/ACK write closes the socket.
    /// No reconnect, command decoding, automatic ACK, or replay is done; the
    /// caller may explicitly ACK applied bytes on a PSYNC session with a known
    /// offset base.
    pub async fn replicate(
        self,
        request: ReplicationRequest,
        limits: ReplicationLimits,
        deadline: Instant,
    ) -> Result<ReplicationSession<S, I>, Error> {
        start(self, request, limits, deadline).await
    }
}

impl<S: AsyncRead + AsyncWrite + Send + Unpin + 'static, I> Verified<S, I> {
    /// Share it.  Must be called inside a Tokio runtime.
    pub fn share(self, config: SharedConfig) -> (Shared, I) {
        (
            Shared::start(self.line.into_stream(), config),
            self.identity,
        )
    }
}

impl<S, I> std::fmt::Debug for Verified<S, I> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Verified")
            .field("generation", &self.generation)
            .finish_non_exhaustive()
    }
}

impl Login {
    /// `AUTH` and `SELECT`, as far as they are needed.
    fn request(&self) -> Option<Request> {
        let mut request = self.password.as_ref().map(|password| {
            let request = Request::new("AUTH");
            match &self.user {
                Some(user) => request.arg(user),
                None => request,
            }
            .arg(password)
        });
        if self.database != 0 {
            let select = match request {
                Some(request) => request.and("SELECT"),
                None => Request::new("SELECT"),
            };
            request = Some(select.number(i64::from(self.database)));
        }
        request
    }
}

/// One server by its name, over TCP and with TLS if it has a configuration
/// for that.
#[derive(Clone)]
pub struct Endpoint {
    host: String,
    port: u16,
    tls: Option<(ServerName<'static>, Arc<ClientConfig>)>,
}

impl Endpoint {
    /// Read `redis://` or `rediss://[user[:password]@]host[:port][/database]`.
    ///
    /// `tls` belongs to `rediss` and to nothing else: a URL that would leave
    /// it out is refused, and so is one without it that asks for encryption.
    /// So is all that this crate does not know, a query or a fragment too,
    /// rather than left out in silence.  An error never repeats the URL.
    pub fn from_url(url: &str, tls: Option<Arc<ClientConfig>>) -> Result<(Self, Login), Error> {
        let no = |why| Error::unsent(Kind::Refused(why), Stage::Check);
        let (scheme, rest) = url.split_once("://").ok_or(no("not a Redis URL"))?;
        let encrypted = match scheme {
            "redis" | "valkey" => false,
            "rediss" | "valkeys" => true,
            _ => return Err(no("not a Redis URL")),
        };
        if encrypted != tls.is_some() {
            return Err(no(if encrypted {
                "the URL asks for TLS and there is no configuration for it"
            } else {
                "TLS is configured and the URL does not ask for it"
            }));
        }
        if rest.contains(['?', '#']) || rest.contains(|letter: char| letter.is_ascii_control()) {
            return Err(no("the Redis URL has an option that is not known"));
        }
        let (server, path) = rest.split_once('/').unwrap_or((rest, ""));
        let (login, address) = match server.rsplit_once('@') {
            Some((login, address)) => (Some(login), address),
            None => (None, server),
        };
        let database = match path {
            "" => 0,
            path if path.bytes().all(|byte| byte.is_ascii_digit()) => path
                .parse()
                .map_err(|_| no("the database in the Redis URL is not a number"))?,
            _ => return Err(no("the database in the Redis URL is not a number")),
        };
        let (host, port) = match address.strip_prefix('[') {
            Some(rest) => {
                let (host, port) = rest.split_once(']').ok_or(no("no host in the Redis URL"))?;
                let port = match port {
                    "" => None,
                    port => Some(port.strip_prefix(':').ok_or(no("no port after the host"))?),
                };
                (host, port)
            }
            None => match address.split_once(':') {
                Some((host, port)) => (host, Some(port)),
                None => (address, None),
            },
        };
        let port = match port {
            None => 6379,
            Some(port) if port.bytes().all(|byte| byte.is_ascii_digit()) => port
                .parse()
                .ok()
                .filter(|port| *port != 0)
                .ok_or(no("the port in the Redis URL is not one"))?,
            Some(_) => return Err(no("the port in the Redis URL is not one")),
        };
        let mut user = None;
        let mut password = None;
        if let Some(login) = login {
            let bad = || no("the login in the Redis URL is not readable");
            let (name, secret) = match login.split_once(':') {
                Some((name, secret)) => (name, Some(secret)),
                None => (login, None),
            };
            if !name.is_empty() {
                user = Some(decode(name).ok_or_else(bad)?);
            }
            if let Some(secret) = secret.filter(|secret| !secret.is_empty()) {
                password = Some(decode(secret).ok_or_else(bad)?);
            }
            if user.is_some() && password.is_none() {
                return Err(no("the Redis URL has a user and no password"));
            }
        }
        let login = Login {
            user,
            password,
            database,
        };
        Ok((Self::new(host, port, tls)?, login))
    }

    /// The server that `host`, a name or an address, and `port` lead to.
    pub fn new(host: &str, port: u16, tls: Option<Arc<ClientConfig>>) -> Result<Self, Error> {
        let no = |why| Error::unsent(Kind::Refused(why), Stage::Check);
        let name = ServerName::try_from(host.to_owned());
        let name = name.map_err(|_| no("the Redis host is not a name or an address"))?;
        Ok(Self {
            host: host.to_owned(),
            port,
            tls: tls.map(|config| (name, config)),
        })
    }

    async fn addresses(&self, deadline: Instant) -> Result<Vec<SocketAddr>, Error> {
        if let Ok(address) = self.host.parse::<IpAddr>() {
            return Ok(vec![(address, self.port).into()]);
        }
        let failed = |kind| Error::unsent(kind, Stage::Resolve);
        let found = timeout_at(deadline, lookup_host((self.host.as_str(), self.port)))
            .await
            .map_err(|_| failed(Kind::TimedOut))?
            .map_err(|error| failed(Kind::Io(error.kind())))?;
        let found: Vec<_> = found.collect();
        if found.is_empty() {
            return Err(failed(Kind::Io(std::io::ErrorKind::NotFound)));
        }
        Ok(found)
    }
}

/// Undo `%xx`.
fn decode(text: &str) -> Option<String> {
    let mut decoded = Vec::with_capacity(text.len());
    let mut bytes = text.bytes();
    while let Some(byte) = bytes.next() {
        decoded.push(if byte == b'%' {
            let mut digit = || char::from(bytes.next()?).to_digit(16);
            u8::try_from(digit()? * 16 + digit()?).ok()?
        } else {
            byte
        });
    }
    String::from_utf8(decoded).ok()
}

impl Dial for Endpoint {
    type Stream = Stream;

    async fn dial(&self, deadline: Instant) -> Result<Stream, Error> {
        let addresses = self.addresses(deadline).await?;
        let mut last = Kind::TimedOut;
        let mut connected = None;
        for (tried, address) in addresses.iter().enumerate() {
            // One that does not answer leaves the others their share.
            let now = Instant::now();
            let others = u32::try_from(addresses.len() - tried).unwrap_or(u32::MAX);
            let share = now + deadline.saturating_duration_since(now) / others;
            last = match timeout_at(share, TcpStream::connect(address)).await {
                Ok(Ok(stream)) => {
                    connected = Some(stream);
                    break;
                }
                Ok(Err(error)) => Kind::Io(error.kind()),
                Err(_) => Kind::TimedOut,
            };
        }
        let stream = connected.ok_or_else(|| Error::unsent(last, Stage::Connect))?;
        // Small commands must not wait for the peer to confirm the last one.
        stream
            .set_nodelay(true)
            .map_err(|error| Error::unsent(Kind::Io(error.kind()), Stage::Connect))?;
        let Some((name, config)) = &self.tls else {
            return Ok(Stream::Plain(stream));
        };
        let connector = TlsConnector::from(Arc::clone(config));
        match timeout_at(deadline, connector.connect(name.clone(), stream)).await {
            Ok(Ok(stream)) => Ok(Stream::Tls(Box::new(stream))),
            Ok(Err(error)) => Err(Error::unsent(broken(&error), Stage::Tls)),
            Err(_) => Err(Error::unsent(Kind::TimedOut, Stage::Tls)),
        }
    }
}

/// Shows no host: that can be a customer's.
impl std::fmt::Debug for Endpoint {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Endpoint")
            .field("tls", &self.tls.is_some())
            .finish_non_exhaustive()
    }
}

/// What an [`Endpoint`] opens.
pub enum Stream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl std::fmt::Debug for Stream {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Plain(_) => "Stream(plain)",
            Self::Tls(_) => "Stream(TLS)",
        })
    }
}

impl AsyncRead for Stream {
    #[inline]
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_read(context, buffer),
            Self::Tls(stream) => Pin::new(stream).poll_read(context, buffer),
        }
    }
}

impl AsyncWrite for Stream {
    #[inline]
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_write(context, bytes),
            Self::Tls(stream) => Pin::new(stream).poll_write(context, bytes),
        }
    }

    #[inline]
    fn poll_flush(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_flush(context),
            Self::Tls(stream) => Pin::new(stream).poll_flush(context),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_shutdown(context),
            Self::Tls(stream) => Pin::new(stream).poll_shutdown(context),
        }
    }
}
