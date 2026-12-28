//! The app's end, for programs.  What a web page or a phone needs beside it
//! is not here yet.

use std::{
    io,
    net::IpAddr,
    pin::Pin,
    sync::{Arc, OnceLock, Weak},
    task::{Context, Poll, ready},
    time::Duration,
};

use aws_lc_rs::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::Bytes;
use futures_util::task::AtomicWaker;
use http::{Request, Response};
use http_body_util::{BodyExt, combinators::BoxBody};
use hyper::{body::Body as _, client::conn::http2::SendRequest, rt::Executor};
use hyper_util::rt::{TokioIo, TokioTimer};
use rustls::{
    DigitallySignedStruct, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::WebPkiSupportedAlgorithms,
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    sync::watch,
};
use tokio_rustls::{TlsConnector, client::TlsStream};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_util::sync::{CancellationToken, DropGuard};
use tunnel_connector::TICKET_HEADER;
use zeroize::Zeroizing;

use crate::{
    ALPN, Answer, EXPORTER, FIRST, FIRST_READ, Fingerprint, Hello, Invite, LARGE_FRAME, MAX_FRAME,
    MOST_HERE, PATH, Refusal,
    link::{self, Io},
    packed::{self, Pack, Unpack},
    pass::{PASS, PassKey},
    provider, to_sign, upload, write_frame,
};

pub type Body = BoxBody<Bytes, io::Error>;

/// A TLS record and its head fit twice.
const COPY: usize = 34 * 1024;

/// A link that dies without a word, as when a phone changes networks, is only
/// seen by asking.
const PING_INTERVAL: Duration = Duration::from_secs(15);
const PING_TIMEOUT: Duration = Duration::from_secs(10);

/// An app's own key.
pub struct AppKey(EcdsaKeyPair);

impl std::fmt::Debug for AppKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "AppKey({})", self.id())
    }
}

impl AppKey {
    /// # Errors
    /// No randomness.
    pub fn generate() -> io::Result<Self> {
        EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING)
            .map(Self)
            .map_err(io::Error::other)
    }

    /// The key an app kept from an earlier run.
    ///
    /// # Errors
    /// Bytes that are no P-256 key.
    pub fn from_pkcs8(der: &[u8]) -> io::Result<Self> {
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, der)
            .map(Self)
            .map_err(io::Error::other)
    }

    /// What an app has to keep to be let in again: PKCS #8, unencrypted.  It
    /// belongs in the system's store for secrets, such as a Mac's keychain.
    /// An app that loses it, by a reinstall for example, is a new app to the
    /// machine and needs a new invite.
    ///
    /// # Errors
    /// A key that cannot be written.
    pub fn to_pkcs8(&self) -> io::Result<Zeroizing<Vec<u8>>> {
        let der = self.0.to_pkcs8v1().map_err(io::Error::other)?;
        Ok(Zeroizing::new(der.as_ref().to_vec()))
    }

    #[must_use]
    pub fn id(&self) -> Fingerprint {
        Fingerprint::of(self.0.public_key().as_ref())
    }

    pub(crate) fn pass_key(&self) -> PassKey {
        PassKey::of(self.0.public_key().as_ref())
    }

    pub(crate) fn hello(
        &self,
        exported: &[u8; 32],
        invite: Option<(&Invite, &str)>,
        here: Option<&[IpAddr]>,
    ) -> io::Result<Hello> {
        let signature = self
            .0
            .sign(&SystemRandom::new(), &to_sign(exported))
            .map_err(io::Error::other)?;
        Ok(Hello {
            key: URL_SAFE_NO_PAD.encode(self.0.public_key()),
            signature: URL_SAFE_NO_PAD.encode(signature),
            invite: invite.map(|(invite, _)| invite.secret()),
            name: invite.map(|(_, name)| name.to_owned()),
            zstd: true,
            here: here.map(|here| {
                here.iter()
                    .take(MOST_HERE)
                    .map(ToString::to_string)
                    .collect()
            }),
        })
    }
}

/// Accepts the one key an app knows, and nothing a certificate says.
#[derive(Debug)]
struct Known {
    machine: Fingerprint,
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for Known {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let certificate = rustls::server::ParsedCertificate::try_from(end_entity)?;
        if Fingerprint::of(&certificate.subject_public_key_info()) == self.machine {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::CertificateError::ApplicationVerificationFailure.into())
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.3 only".into()))
    }

    /// That the far end holds the key, now.
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// An open connection.  Whether the machine lets the app in shows with its
/// first answer, because asking first would cost a round trip.
#[derive(Clone, Debug)]
pub struct Connection {
    pub http: SendRequest<Body>,
    answered: Arc<OnceLock<Answer>>,
    progress: watch::Receiver<Progress>,
}

/// How far the machine has come with its first bytes.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum Progress {
    Opening,
    LetIn,
    /// It has also said that it takes WebSockets.
    Whole,
}

/// Hyper reads the welcome and SETTINGS in a separate task. Neither has to
/// wake its request dispatcher while idle. Check readiness *after* that task
/// has processed input, and stop observing once both have arrived.
#[derive(Clone)]
struct OpeningExecutor(Weak<AtomicWaker>);

impl<F> Executor<F> for OpeningExecutor
where
    F: Future<Output = ()> + Send + 'static,
{
    fn execute(&self, task: F) {
        if self.0.strong_count() == 0 {
            upload::AppExecutor.execute(task);
            return;
        }
        // An upload can start before the welcome and SETTINGS arrive.
        // Keep its cancellation scope on both sides of this transition.
        let observer = self.0.clone();
        upload::AppExecutor.execute(async move {
            let mut task = std::pin::pin!(task);
            std::future::poll_fn(|cx| {
                let result = task.as_mut().poll(cx);
                if let Some(observer) = observer.upgrade() {
                    observer.wake();
                }
                result
            })
            .await
        });
    }
}

impl Connection {
    #[must_use]
    pub fn is_let_in(&self) -> bool {
        matches!(self.answered.get(), Some(Answer::Welcome { .. }))
    }

    /// Wait until the machine lets the app in.  Requests need not wait.
    ///
    /// # Errors
    /// A connection that ended first ([`Self::refusal`] says if the machine
    /// refused).
    pub async fn welcomed(&self) -> io::Result<()> {
        self.reached(Progress::LetIn).await
    }

    /// Wait until a [`websocket`] can be asked for.
    ///
    /// # Errors
    /// As [`Self::welcomed`].
    pub async fn takes_websockets(&self) -> io::Result<()> {
        self.reached(Progress::Whole).await
    }

    async fn reached(&self, wanted: Progress) -> io::Result<()> {
        let mut progress = self.progress.clone();
        let there = progress.wait_for(|now| *now >= wanted).await;
        there.map(drop).map_err(|_| match self.refusal() {
            Some(_) => io::ErrorKind::PermissionDenied.into(),
            None => io::ErrorKind::UnexpectedEof.into(),
        })
    }

    /// Why the machine let the app no further, once a request failed for it.
    #[must_use]
    pub fn refusal(&self) -> Option<Refusal> {
        match self.answered.get()? {
            Answer::Refused { why } => Some(*why),
            Answer::Welcome { .. } => None,
        }
    }

    /// To show the relay when it has no place left for this app, each of them
    /// once ([`connect_websocket`]).  None before the first answer.
    #[must_use]
    pub fn tickets(&self) -> &[String] {
        match self.answered.get() {
            Some(Answer::Welcome { tickets, .. }) => tickets,
            _ => &[],
        }
    }

    /// Where the machine itself takes connections ([`Invite::direct`]), as it
    /// said over this connection.  `None` before the first answer.
    #[must_use]
    pub fn direct(&self) -> Option<&[String]> {
        match self.answered.get()? {
            Answer::Welcome { direct, .. } => Some(direct),
            Answer::Refused { .. } => None,
        }
    }

    /// Whether [`Connection::direct`] is only for now: the machine opened that
    /// for this app and closes it again.
    #[must_use]
    pub fn direct_is_passing(&self) -> bool {
        matches!(
            self.answered.get(),
            Some(Answer::Welcome { passing: true, .. })
        )
    }

    /// Send a request once there is room for it.  Its body is packed if the
    /// machine has said that it can unpack it and that is worth it, and the
    /// answer is as the service gave it.
    ///
    /// # Errors
    /// A connection that ended, or an answer packed in another way.
    pub async fn send(
        &mut self,
        request: Request<Body>,
    ) -> io::Result<Response<BoxBody<Bytes, io::Error>>> {
        let unpacks = matches!(
            self.answered.get(),
            Some(Answer::Welcome { zstd: true, .. })
        );
        let (mut head, mut body) = request.into_parts();
        if unpacks && head.method != http::Method::CONNECT && !body.is_end_stream() {
            // Hyper has not yet supplied Content-Length for a fixed body.
            let exact = body.size_hint().exact();
            if packed::packs_request(head.uri.path(), &head.headers, exact) {
                // Preserve the original length before packing hides it.
                if let Some(length) = exact {
                    head.headers
                        .insert(http::header::CONTENT_LENGTH, length.into());
                }
                packed::mark(&mut head.headers);
                body = Pack::new(body)?.map_err(io::Error::other).boxed();
            }
        }
        self.http.ready().await.map_err(io::Error::other)?;
        let (body, guard) = upload::from_app(body);
        let answer = self.http.send_request(Request::from_parts(head, body));
        let (mut head, body) = answer.await.map_err(io::Error::other)?.into_parts();
        let body = upload::Reply::new(body, guard);
        let body = if packed::unmark(&mut head.headers)? {
            Unpack::new(body)?.map_err(io::Error::other).boxed()
        } else {
            body.map_err(io::Error::other).boxed()
        };
        Ok(Response::from_parts(head, body))
    }
}

/// Connect to `machine` over `io`, whoever carries it.
///
/// `invite` lets an app in that the machine does not know yet, with the name
/// people will see.  `server_name` is what a relay routes by when it passes
/// TLS through, and leaves this end unsaid otherwise.
///
/// # Errors
/// A far end that does not hold the machine's key, before anything of the
/// app's was sent.
pub async fn connect<S: Io + 'static>(
    io: S,
    machine: Fingerprint,
    key: &AppKey,
    invite: Option<(&Invite, &str)>,
    server_name: Option<&str>,
) -> io::Result<Connection> {
    connect_with(io, machine, server_name, |exported| {
        key.hello(exported, invite, None)
    })
    .await
}

/// Connect to `machine` through the relay at `hostname`, over `io`, which
/// leads there.  How TLS begins goes along with the request, which saves a
/// round trip, and so does what the machine knows this app by, which keeps a
/// crowd of strangers from pushing it out.
///
/// `ticket` is for a second try after [`no_place_left`], and tells the relay
/// that some app comes which the machine knows.  An app without any has that
/// of its [`Invite`].
///
/// # Errors
/// As [`connect`], or a relay that opens no WebSocket.
pub async fn connect_websocket<S: Io + 'static>(
    io: S,
    hostname: &str,
    machine: Fingerprint,
    key: &AppKey,
    invite: Option<(&Invite, &str)>,
    ticket: Option<&str>,
) -> io::Result<Connection> {
    open_websocket(io, hostname, machine, key, invite, ticket, None).await
}

/// The same, by the relay, for an app that the machine knows and that would
/// like to come to the machine itself.  Its computer has the addresses `here`,
/// of which the machine hears the first 32.  [`Connection::direct`] says where it can
/// come, once there was an answer.
///
/// # Errors
/// As [`connect_websocket`].
pub async fn connect_and_ask<S: Io + 'static>(
    io: S,
    hostname: &str,
    machine: Fingerprint,
    key: &AppKey,
    here: &[IpAddr],
) -> io::Result<Connection> {
    open_websocket(io, hostname, machine, key, None, None, Some(here)).await
}

async fn open_websocket<S: Io + 'static>(
    io: S,
    hostname: &str,
    machine: Fingerprint,
    key: &AppKey,
    invite: Option<(&Invite, &str)>,
    ticket: Option<&str>,
    here: Option<&[IpAddr]>,
) -> io::Result<Connection> {
    let mut request = format!("wss://{hostname}{PATH}")
        .into_client_request()
        .map_err(io::Error::other)?;
    if let Some(ticket) = ticket {
        let ticket = ticket.parse().map_err(io::Error::other)?;
        request.headers_mut().insert(TICKET_HEADER, ticket);
    }
    let pass = invite.map_or_else(
        || key.pass_key(),
        |(invite, _)| PassKey::of(invite.secret().as_bytes()),
    );
    let (near, mut far) = tokio::io::duplex(1 << 16);
    let gone = CancellationToken::new();
    let near = CarrierEnd {
        io: near,
        _lifetime: gone.clone().drop_guard(),
    };
    let carried = async {
        // Whole in one piece, as TLS writes it.
        let mut first = Vec::with_capacity(1 << 14);
        far.read_buf(&mut first).await?;
        for (name, value) in [
            (FIRST, URL_SAFE_NO_PAD.encode(&first)),
            (PASS, pass.pass(&first)),
        ] {
            let value = value.parse().map_err(io::Error::other)?;
            request.headers_mut().insert(name, value);
        }
        let (socket, answer) =
            tokio_tungstenite::client_async_with_config(request, io, Some(link::limits()))
                .await
                .map_err(io::Error::other)?;
        let mut socket = link::stream(socket);
        if answer
            .headers()
            .get(FIRST)
            .is_none_or(|it| it != FIRST_READ)
        {
            socket.write_all(&first).await?;
            socket.flush().await?;
        }
        // A whole record at a time, and more when there is more.
        tokio::spawn(async move {
            tokio::select! {
                // Let an ordinary close finish if it can. A silent peer may
                // otherwise keep the reverse copy alive after the app leaves.
                biased;
                _ = tokio::io::copy_bidirectional_with_sizes(&mut far, &mut socket, COPY, COPY) => {}
                () = gone.cancelled() => {}
            }
        });
        Ok(())
    };
    let connecting = connect_with(near, machine, None, |exported| {
        key.hello(exported, invite, here)
    });
    let (connection, ()) = tokio::try_join!(connecting, carried)?;
    Ok(connection)
}

/// Whether the relay had no place for this connection, which a ticket helps
/// against.
#[must_use]
pub fn no_place_left(error: &io::Error) -> bool {
    use tokio_tungstenite::tungstenite::Error;
    let error = error.get_ref().and_then(|error| error.downcast_ref());
    let Some(Error::Http(answer)) = error else {
        return false;
    };
    let headers = answer.headers();
    let busy = |name| headers.get(name).is_some_and(|code| code == "busy");
    ["agent-uplink-error", "x-t3-relay-error"]
        .into_iter()
        .any(busy)
}

pub(crate) async fn connect_with<S: Io + 'static>(
    io: S,
    machine: Fingerprint,
    server_name: Option<&str>,
    hello: impl FnOnce(&[u8; 32]) -> io::Result<Hello>,
) -> io::Result<Connection> {
    let provider = provider();
    let known = Known {
        machine,
        algorithms: provider.signature_verification_algorithms,
    };
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(io::Error::other)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(known))
        .with_no_client_auth();
    config.alpn_protocols = vec![ALPN.to_vec()];
    config.enable_sni = server_name.is_some();
    config.resumption = rustls::client::Resumption::disabled();
    let name = ServerName::try_from(server_name.unwrap_or("machine.invalid").to_owned())
        .map_err(io::Error::other)?;
    let mut tls = TlsConnector::from(Arc::new(config))
        .connect(name, io)
        .await?;
    let exported = tls
        .get_ref()
        .1
        .export_keying_material([0; 32], EXPORTER, None)
        .map_err(io::Error::other)?;
    write_frame(&mut tls, &hello(&exported)?).await?;
    let answered = Arc::new(OnceLock::new());
    let observer = Arc::new(AtomicWaker::new());
    let executor = OpeningExecutor(Arc::downgrade(&observer));
    let mut http = hyper::client::conn::http2::Builder::new(executor);
    http.timer(TokioTimer::new())
        .initial_stream_window_size(8 << 20)
        .initial_connection_window_size(16 << 20)
        .max_frame_size(LARGE_FRAME);
    if cfg!(feature = "client-keepalive") {
        http.keep_alive_interval(PING_INTERVAL)
            .keep_alive_timeout(PING_TIMEOUT)
            .keep_alive_while_idle(true);
    }
    let (http, connection) = http
        .handshake(TokioIo::new(Welcomed::new(tls, answered.clone())))
        .await
        .map_err(io::Error::other)?;
    let (tell, progress) = watch::channel(Progress::Opening);
    let said = answered.clone();
    tokio::spawn(async move {
        let mut connection = std::pin::pin!(connection);
        let mut opening = Some(observer);
        std::future::poll_fn(|cx| {
            let Some(observer) = &opening else {
                return connection.as_mut().poll(cx);
            };
            observer.register(cx.waker());
            let ended = connection.as_mut().poll(cx);
            let now = match said.get() {
                Some(Answer::Welcome { .. })
                    if connection.is_extended_connect_protocol_enabled() =>
                {
                    opening = None;
                    Progress::Whole
                }
                Some(Answer::Welcome { .. }) => Progress::LetIn,
                _ => Progress::Opening,
            };
            tell.send_if_modified(|was| std::mem::replace(was, now.max(*was)) < now);
            ended
        })
        .await
    });
    Ok(Connection {
        http,
        answered,
        progress,
    })
}

/// A request without a body.
#[must_use]
pub fn empty() -> Body {
    http_body_util::Empty::new()
        .map_err(|never| match never {})
        .boxed()
}

/// Ask for a WebSocket in the service.
///
/// # Errors
/// A path that is none.
pub fn websocket(uri: &str) -> http::Result<Request<Body>> {
    Request::connect(uri)
        .extension(hyper::ext::Protocol::from_static("websocket"))
        .body(empty())
}

/// The connection after the hello.  The machine's answer comes before its
/// first bytes of HTTP, and waiting for it would cost a round trip.
struct Welcomed<S> {
    tls: TlsStream<S>,
    /// What has come of the answer, until it is whole.
    answer: Option<Vec<u8>>,
    answered: Arc<OnceLock<Answer>>,
}

impl<S> Welcomed<S> {
    const fn new(tls: TlsStream<S>, answered: Arc<OnceLock<Answer>>) -> Self {
        Self {
            tls,
            answer: Some(Vec::new()),
            answered,
        }
    }
}

impl<S: Io> Welcomed<S> {
    fn poll_answer(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while let Some(answer) = &mut self.answer {
            let wanted = match answer.get(..2) {
                Some(length) => {
                    let length = u16::from_be_bytes([length[0], length[1]]);
                    if length > MAX_FRAME {
                        return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
                    }
                    2 + usize::from(length)
                }
                None => 2,
            };
            if answer.len() == wanted && wanted > 2 {
                let said: Answer = serde_json::from_slice(&answer[2..])?;
                self.answer = None;
                let let_in = match &said {
                    Answer::Welcome { .. } => Ok(()),
                    Answer::Refused { .. } => Err(io::ErrorKind::PermissionDenied.into()),
                };
                let _ = self.answered.set(said);
                return Poll::Ready(let_in);
            }
            let mut rest = vec![0; wanted - answer.len()];
            let mut buffer = ReadBuf::new(&mut rest);
            ready!(Pin::new(&mut self.tls).poll_read(cx, &mut buffer))?;
            if buffer.filled().is_empty() {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            answer.extend_from_slice(buffer.filled());
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: Io> AsyncRead for Welcomed<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        ready!(self.poll_answer(cx))?;
        Pin::new(&mut self.tls).poll_read(cx, buf)
    }
}

impl<S: Io> AsyncWrite for Welcomed<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.tls).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tls).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tls).poll_shutdown(cx)
    }
}

/// Tie the copier to the actual I/O. Connect can be cancelled before a
/// Connection exists, and an upgraded stream can outlive the last handle.
struct CarrierEnd {
    io: tokio::io::DuplexStream,
    _lifetime: DropGuard,
}

impl AsyncRead for CarrierEnd {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl AsyncWrite for CarrierEnd {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}
