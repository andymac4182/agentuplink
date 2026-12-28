//! The other end: a person's own computer connects through their device
//! (docs/connect.md).

use std::{
    io::{self, Write},
    path::{Path, PathBuf},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
    time::Duration,
};

use bytes::Bytes;
use futures_util::{Sink, SinkExt, Stream};
use http::{HeaderValue, Request, StatusCode, header};
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::TcpStream,
    time::{Instant, Sleep},
};
use tokio_rustls::client::TlsStream;
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{self, Message, client::IntoClientRequest, protocol::WebSocketConfig},
};
use tunnel_connector::{CONNECT_CLIENT_ID, CapsuleIo, Protocol, Target};
use url::Url;

use super::{
    Observer,
    join::{self, dial},
    through, trusted,
};

/// An access token is not used in its last minutes.
const LEFT: u64 = 5 * 60;
const OPEN_TIMEOUT: Duration = Duration::from_secs(20);
/// The relay pings more often.
const SILENCE: Duration = Duration::from_secs(80);
const MAX_HEAD: usize = 16 * 1024;
const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";
/// Between a name and its tenant's label, `app--home.example.com`.
const SEPARATOR: &str = "--";

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

#[derive(Clone, Debug)]
pub struct ForwardOptions {
    /// The device's address, `https://app--home.example.com`.
    pub address: String,
    /// The relay's listener for CONNECT, to use that and no WebSocket: a port,
    /// and a host where the device's own name leads elsewhere, as to
    /// CloudFront.
    pub connect_to: Option<(Option<String>, u16)>,
    /// Where sign-ins are kept on this computer.
    pub state_dir: PathBuf,
    pub extra_ca_file: Option<PathBuf>,
    pub proxy: Option<String>,
}

/// What a person has to open to sign in.
#[derive(Clone, Debug, Deserialize)]
pub struct SignIn {
    pub user_code: String,
    pub verification_uri: String,
    pub verification_uri_complete: String,
    device_code: String,
    expires_in: u64,
    interval: u64,
}

/// A sign-in as it is kept.  Whoever has the file can connect as the person.
#[derive(Clone, Deserialize, Serialize)]
struct Kept {
    access_token: String,
    expires_at: u64,
    refresh_token: String,
}

#[derive(Deserialize)]
struct Granted {
    access_token: String,
    expires_in: u64,
    refresh_token: String,
}

impl From<Granted> for Kept {
    fn from(granted: Granted) -> Self {
        Self {
            access_token: granted.access_token,
            expires_at: now() + granted.expires_in,
            refresh_token: granted.refresh_token,
        }
    }
}

/// Why there is no connection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ForwardError {
    /// Nobody is signed in on this computer, or not any more.
    SignedOut,
    Failed(String),
}

impl std::fmt::Display for ForwardError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SignedOut => formatter.write_str("nobody is signed in"),
            Self::Failed(why) => formatter.write_str(why),
        }
    }
}

impl std::error::Error for ForwardError {}

fn failed(error: impl std::fmt::Display) -> ForwardError {
    ForwardError::Failed(error.to_string())
}

pub struct Forwarder {
    host: String,
    port: u16,
    /// The tenant's own address, where people sign in.
    server: String,
    connect_to: Option<(Option<String>, u16)>,
    file: PathBuf,
    tls: Arc<rustls::ClientConfig>,
    proxy: Option<(String, u16)>,
}

impl Forwarder {
    /// # Errors
    /// An address that is no device's, or CAs that cannot be used.
    pub async fn new(options: ForwardOptions, observer: &dyn Observer) -> Result<Self, String> {
        let wrong = "the address is a device's, such as https://app--home.example.com";
        let url = Url::parse(&options.address).map_err(|_| wrong)?;
        let host = url
            .host_str()
            .filter(|_| url.scheme() == "https")
            .ok_or(wrong)?;
        let (label, domain) = host.split_once('.').ok_or(wrong)?;
        let (_, tenant) = label.split_once(SEPARATOR).ok_or(wrong)?;
        let (written, port) = match url.port() {
            Some(port) => (format!(":{port}"), port),
            None => (String::new(), 443),
        };
        let server = format!("{tenant}.{domain}{written}");
        let (_, tls) = trusted(options.extra_ca_file.as_deref(), observer).await?;
        Ok(Self {
            file: options
                .state_dir
                .join("sign-ins")
                .join(format!("{}.json", server.replace(':', "_"))),
            host: host.to_owned(),
            port,
            server: format!("https://{server}"),
            connect_to: options.connect_to,
            tls,
            proxy: through(options.proxy.as_ref())?,
        })
    }

    async fn post(&self, path: &str, fields: &[(&str, &str)]) -> Result<Answer, ForwardError> {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(fields)
            .finish();
        let request =
            Request::post(path).header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
        let sent = join::send(
            &self.server,
            request,
            body.into_bytes(),
            self.tls.clone(),
            self.proxy.clone(),
        );
        sent.await.map_err(failed)
    }

    /// Have a person sign in, and keep the sign-in for later.
    ///
    /// # Errors
    /// What the person or the relay refused.
    pub async fn sign_in(&self, show: &(dyn Fn(&SignIn) + Sync)) -> Result<(), ForwardError> {
        let client = [("client_id", CONNECT_CLIENT_ID)];
        let (status, answer) = self.post("/oauth/device_authorization", &client).await?;
        if status != StatusCode::OK {
            return Err(ForwardError::Failed(format!(
                "{} does not let people connect through devices ({status})",
                self.server
            )));
        }
        let asked: SignIn = serde_json::from_slice(&answer).map_err(failed)?;
        show(&asked);
        let until = Instant::now() + Duration::from_secs(asked.expires_in);
        let mut interval = Duration::from_secs(asked.interval.max(1));
        while Instant::now() < until {
            tokio::time::sleep(interval).await;
            let fields = [
                ("grant_type", DEVICE_GRANT),
                ("client_id", CONNECT_CLIENT_ID),
                ("device_code", &asked.device_code),
            ];
            let Ok((status, answer)) = self.post("/oauth/token", &fields).await else {
                // The person may still answer when the relay is back.
                continue;
            };
            if status == StatusCode::OK {
                let granted: Granted = serde_json::from_slice(&answer).map_err(failed)?;
                let lock = Locked::take(&self.file).await.map_err(failed)?;
                return lock.keep(Some(&granted.into())).map_err(failed);
            }
            match problem(&answer).as_deref() {
                Some("authorization_pending") => {}
                Some("slow_down") => interval += Duration::from_secs(5),
                Some("access_denied") => {
                    return Err(ForwardError::Failed("the sign-in was refused".into()));
                }
                _ if status.is_server_error() => {}
                _ => break,
            }
        }
        Err(ForwardError::Failed(
            "nobody signed in in time; run the command again".into(),
        ))
    }

    /// A token that works for the next minutes at least.  `not` is one that
    /// was refused.
    ///
    /// # Errors
    /// [`ForwardError::SignedOut`] if a person has to sign in.
    pub async fn token(&self, not: Option<&str>) -> Result<String, ForwardError> {
        // Another process may be changing it: of two that did at once, the
        // later would end the sign-in.
        let lock = Locked::take(&self.file).await.map_err(failed)?;
        let kept = lock.read().map_err(failed)?;
        let kept = kept.ok_or(ForwardError::SignedOut)?;
        if kept.expires_at > now() + LEFT && not != Some(kept.access_token.as_str()) {
            return Ok(kept.access_token);
        }
        let fields = [
            ("grant_type", "refresh_token"),
            ("client_id", CONNECT_CLIENT_ID),
            ("refresh_token", &kept.refresh_token),
        ];
        let (status, answer) = self.post("/oauth/token", &fields).await?;
        if status == StatusCode::OK {
            let granted: Granted = serde_json::from_slice(&answer).map_err(failed)?;
            let kept = Kept::from(granted);
            lock.keep(Some(&kept)).map_err(failed)?;
            return Ok(kept.access_token);
        }
        // Something on the way may refuse as well, and the sign-in still be
        // good.
        if problem(&answer).as_deref() != Some("invalid_grant") {
            return Err(ForwardError::Failed(format!(
                "{} cannot answer now ({status})",
                self.server
            )));
        }
        lock.keep(None).map_err(failed)?;
        Err(ForwardError::SignedOut)
    }

    /// End the sign-in on this computer, and every connection made with it.
    ///
    /// # Errors
    /// A relay that does not answer.
    pub async fn sign_out(&self) -> Result<(), ForwardError> {
        let lock = Locked::take(&self.file).await.map_err(failed)?;
        let Some(kept) = lock.read().map_err(failed)? else {
            return Ok(());
        };
        let token = [("token", kept.refresh_token.as_str())];
        let (status, _) = self.post("/oauth/revoke", &token).await?;
        if status != StatusCode::OK {
            return Err(ForwardError::Failed(format!("the relay answered {status}")));
        }
        lock.keep(None).map_err(failed)
    }

    /// TLS with the device's name, whichever host the relay is reached at.
    async fn dial(
        &self,
        host: Option<&str>,
        port: u16,
    ) -> Result<TlsStream<TcpStream>, ForwardError> {
        let tcp = dial(host.unwrap_or(&self.host), port, self.proxy.clone())
            .await
            .map_err(failed)?;
        let _ = tcp.set_nodelay(true);
        let name = rustls::pki_types::ServerName::try_from(self.host.clone()).map_err(failed)?;
        tokio_rustls::TlsConnector::from(self.tls.clone())
            .connect(name, tcp)
            .await
            .map_err(failed)
    }

    /// Open a connection to a TCP target.
    ///
    /// # Errors
    /// Why there is none, in words for a person.
    pub async fn open(&self, target: &Target) -> Result<Box<dyn Connection>, ForwardError> {
        match self.opened(target).await? {
            Opened::Direct(stream) => Ok(stream),
            Opened::Socket(socket) => Ok(Box::new(CapsuleIo::new(Messages::new(*socket)))),
        }
    }

    /// Open an exchange of datagrams with a UDP target.
    ///
    /// # Errors
    /// As [`Self::open`].
    pub async fn associate(&self, target: &Target) -> Result<Datagrams, ForwardError> {
        match self.opened(target).await? {
            Opened::Socket(socket) => Ok(Datagrams(Messages::new(*socket))),
            Opened::Direct(_) => Err(ForwardError::Failed("CONNECT carries no UDP".into())),
        }
    }

    /// Try with the token there is, and once more with a new one.
    async fn opened(&self, target: &Target) -> Result<Opened, ForwardError> {
        let token = self.token(None).await?;
        match self.once(target, &token).await {
            Err(ForwardError::SignedOut) => {
                let token = self.token(Some(&token)).await?;
                self.once(target, &token).await
            }
            opened => opened,
        }
    }

    async fn once(&self, target: &Target, token: &str) -> Result<Opened, ForwardError> {
        let open = async {
            match (&self.connect_to, target.protocol) {
                (Some((host, port)), Protocol::Tcp) => {
                    let stream = self.dial(host.as_deref(), *port).await?;
                    let stream = Self::connect(stream, target, token).await?;
                    Ok(Opened::Direct(Box::new(stream)))
                }
                _ => {
                    let socket = self.websocket(target, token).await?;
                    Ok(Opened::Socket(Box::new(socket)))
                }
            }
        };
        tokio::time::timeout(OPEN_TIMEOUT, open)
            .await
            .unwrap_or_else(|_| Err(ForwardError::Failed("the relay did not answer".into())))
    }

    /// `CONNECT host:port`, as any client of a proxy sends it.
    async fn connect(
        mut stream: TlsStream<TcpStream>,
        target: &Target,
        token: &str,
    ) -> Result<TlsStream<TcpStream>, ForwardError> {
        let to = format!("{}:{}", target.host, target.port);
        let request = format!(
            "CONNECT {to} HTTP/1.1\r\nHost: {to}\r\nProxy-Authorization: Bearer {token}\r\n\r\n"
        );
        stream.write_all(request.as_bytes()).await.map_err(failed)?;
        stream.flush().await.map_err(failed)?;
        // Byte by byte, because what follows is the connection's.
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            if head.len() >= MAX_HEAD {
                return Err(ForwardError::Failed(
                    "the relay's answer is too long".into(),
                ));
            }
            head.push(stream.read_u8().await.map_err(failed)?);
        }
        let head = String::from_utf8_lossy(&head).into_owned();
        let status = head.split(' ').nth(1).unwrap_or_default();
        if status.starts_with('2') {
            return Ok(stream);
        }
        let mut words = String::new();
        let _ = stream.take(512).read_to_string(&mut words).await;
        Err(refused(status, &words))
    }

    async fn websocket(
        &self,
        target: &Target,
        token: &str,
    ) -> Result<WebSocketStream<TlsStream<TcpStream>>, ForwardError> {
        let stream = self.dial(None, self.port).await?;
        let authority = match self.port {
            443 => self.host.clone(),
            port => format!("{}:{port}", self.host),
        };
        let mut request = format!("wss://{authority}{}", target.path())
            .into_client_request()
            .map_err(failed)?;
        let headers = request.headers_mut();
        let bearer = HeaderValue::try_from(format!("Bearer {token}")).map_err(failed)?;
        headers.insert(header::AUTHORIZATION, bearer);
        if target.protocol == Protocol::Tcp {
            let name = HeaderValue::from_static(Protocol::Tcp.upgrade_token());
            headers.insert(header::SEC_WEBSOCKET_PROTOCOL, name);
        }
        let trial = std::env::var("AGENT_UPLINK_FORWARD_WS_READ_16K");
        let settings = websocket_settings(trial.as_deref().ok());
        match tokio_tungstenite::client_async_with_config(request, stream, Some(settings)).await {
            Ok((socket, _)) => Ok(socket),
            Err(tungstenite::Error::Http(answer)) => {
                let body = String::from_utf8_lossy(answer.body().as_deref().unwrap_or_default());
                // It is as it was on the wire, and what is between here and
                // the relay may have cut it into chunks.
                let words = if answer.headers().contains_key(header::TRANSFER_ENCODING) {
                    body.split("\r\n").nth(1).unwrap_or_default()
                } else {
                    &body
                };
                Err(refused(answer.status().as_str(), words))
            }
            Err(error) => Err(failed(error)),
        }
    }
}

// Only the caller's forwarding WebSocket. A frame can still grow the buffer
// beyond the initial reservation, and the limit applies to the whole message.
fn websocket_settings(trial: Option<&str>) -> WebSocketConfig {
    let settings = WebSocketConfig::default().max_message_size(Some(1024 * 1024));
    if trial == Some("1") {
        settings.read_buffer_size(16 * 1024)
    } else {
        settings
    }
}

type Answer = (StatusCode, Bytes);

enum Opened {
    Direct(Box<TlsStream<TcpStream>>),
    Socket(Box<WebSocketStream<TlsStream<TcpStream>>>),
}

/// A connection in either form.
pub trait Connection: AsyncRead + AsyncWrite + Send + Unpin {}
impl<S: AsyncRead + AsyncWrite + Send + Unpin> Connection for S {}

fn problem(answer: &[u8]) -> Option<String> {
    #[derive(Deserialize)]
    struct Problem {
        error: String,
    }
    serde_json::from_slice::<Problem>(answer)
        .ok()
        .map(|problem| problem.error)
}

fn refused(status: &str, words: &str) -> ForwardError {
    if matches!(status, "401" | "407") {
        return ForwardError::SignedOut;
    }
    let words: String = words
        .trim()
        .chars()
        .filter(|letter| !letter.is_control())
        .take(300)
        .collect();
    ForwardError::Failed(if words.is_empty() || words.starts_with('<') {
        format!("the relay answered {status}")
    } else {
        words
    })
}

/// The file of a sign-in while nobody else on this computer changes it.
struct Locked {
    file: PathBuf,
    _lock: std::fs::File,
}

impl Locked {
    async fn take(file: &Path) -> Result<Self, String> {
        let file = file.to_owned();
        tokio::task::spawn_blocking(move || {
            let failed = |error: io::Error| format!("{}: {error}", file.display());
            let mut builder = std::fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
            builder
                .create(file.parent().unwrap_or(Path::new(".")))
                .map_err(failed)?;
            let lock = std::fs::OpenOptions::new()
                .create(true)
                .truncate(false)
                .write(true)
                .open(file.with_extension("lock"))
                .map_err(failed)?;
            lock.lock().map_err(failed)?;
            Ok(Self { file, _lock: lock })
        })
        .await
        .map_err(|error| error.to_string())?
    }

    fn read(&self) -> Result<Option<Kept>, String> {
        match std::fs::read(&self.file) {
            // One that cannot be read is as good as none.
            Ok(text) => Ok(serde_json::from_slice(&text).ok()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(format!("{}: {error}", self.file.display())),
        }
    }

    fn keep(&self, kept: Option<&Kept>) -> io::Result<()> {
        let Some(kept) = kept else {
            return std::fs::remove_file(&self.file);
        };
        let staged = self.file.with_extension("new");
        let _ = std::fs::remove_file(&staged);
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options.open(&staged)?;
        file.write_all(&serde_json::to_vec(kept)?)?;
        file.sync_all()?;
        std::fs::rename(&staged, &self.file)
    }
}

/// The binary messages of a WebSocket to the relay.
struct Messages<S = TlsStream<TcpStream>> {
    socket: WebSocketStream<S>,
    unread: Bytes,
    silence: Pin<Box<Sleep>>,
    /// Whether half of [`SILENCE`] has passed.
    late: bool,
}

fn broken(error: tungstenite::Error) -> io::Error {
    match error {
        tungstenite::Error::Io(error) => error,
        error => io::Error::new(io::ErrorKind::ConnectionReset, error),
    }
}

impl<S: Connection> Messages<S> {
    fn new(socket: WebSocketStream<S>) -> Self {
        Self {
            socket,
            unread: Bytes::new(),
            silence: Box::pin(tokio::time::sleep(SILENCE / 2)),
            late: false,
        }
    }

    fn poll_message(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Option<Bytes>>> {
        loop {
            let Poll::Ready(message) = Pin::new(&mut self.socket).poll_next(cx) else {
                ready!(self.silence.as_mut().poll(cx));
                if self.late {
                    return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
                }
                // It may be that nobody listened for the first half.
                self.late = true;
                self.silence.as_mut().reset(Instant::now() + SILENCE / 2);
                continue;
            };
            self.late = false;
            self.silence.as_mut().reset(Instant::now() + SILENCE / 2);
            match message.transpose().map_err(broken)? {
                None | Some(Message::Close(_)) => return Poll::Ready(Ok(None)),
                Some(Message::Binary(bytes)) => return Poll::Ready(Ok(Some(bytes))),
                Some(_) => {}
            }
        }
    }
}

impl<S: Connection> AsyncRead for Messages<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while this.unread.is_empty() {
            match ready!(this.poll_message(cx))? {
                Some(bytes) => this.unread = bytes,
                None => return Poll::Ready(Ok(())),
            }
        }
        let length = this.unread.len().min(buffer.remaining());
        buffer.put_slice(&this.unread.split_to(length));
        Poll::Ready(Ok(()))
    }
}

impl<S: Connection> AsyncWrite for Messages<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut socket = Pin::new(&mut self.get_mut().socket);
        ready!(socket.as_mut().poll_ready(cx)).map_err(broken)?;
        let message = Message::Binary(Bytes::copy_from_slice(bytes));
        socket.start_send(message).map_err(broken)?;
        Poll::Ready(Ok(bytes.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().socket)
            .poll_flush(cx)
            .map_err(broken)
    }

    /// The capsules inside say that one side is done.  The socket goes on.
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_flush(cx)
    }
}

/// An exchange of datagrams with one target.
pub struct Datagrams(Messages);

impl Datagrams {
    /// # Errors
    /// The end of the exchange.
    pub async fn send(&mut self, payload: &[u8]) -> io::Result<()> {
        let message = Message::Binary(Bytes::copy_from_slice(payload));
        self.0.socket.send(message).await.map_err(broken)
    }

    /// The next one that came back; `None` at the end.
    ///
    /// # Errors
    /// An end that nobody meant.
    pub async fn receive(&mut self) -> io::Result<Option<Bytes>> {
        std::future::poll_fn(|cx| self.0.poll_message(cx)).await
    }
}

#[cfg(test)]
mod tests {
    use futures_util::FutureExt;
    use tungstenite::error::CapacityError;
    use tungstenite::protocol::frame::coding::{Data, OpCode};
    use tungstenite::protocol::{Role, frame::Frame};

    use super::*;

    #[test]
    fn forward_buffer_changes_only_the_read_size_on_explicit_opt_in() {
        let base = WebSocketConfig::default();
        assert_eq!(base.read_buffer_size, 128 * 1024);
        for (trial, kib) in [
            (None, 128),
            (Some("0"), 128),
            (Some("true"), 128),
            (Some("1 "), 128),
            (Some("1"), 16),
        ] {
            let got = websocket_settings(trial);
            assert_eq!(got.read_buffer_size, kib * 1024);
            assert_eq!(got.max_message_size, Some(1024 * 1024));
            assert_eq!(got.max_frame_size, base.max_frame_size);
            assert_eq!(got.write_buffer_size, base.write_buffer_size);
            assert_eq!(got.max_write_buffer_size, base.max_write_buffer_size);
            assert_eq!(got.accept_unmasked_frames, base.accept_unmasked_frames);
        }
    }

    async fn client<S: Connection>(stream: S, trial: Option<&str>) -> Messages<S> {
        // As after a successful upgrade with no frame bytes in the HTTP tail.
        let config = Some(websocket_settings(trial));
        let socket =
            WebSocketStream::from_partially_read(stream, vec![], Role::Client, config).await;
        Messages::new(socket)
    }

    #[tokio::test]
    async fn forward_buffer_first_read_and_binary_delivery() {
        // A one-byte message followed by more than either reader can take at once.
        let mut wire = b"\x82\x01a".to_vec();
        let payload = Bytes::from(vec![7; 128 * 1024]);
        Frame::message(payload.clone(), OpCode::Data(Data::Binary), true)
            .format(&mut wire)
            .unwrap();
        Frame::close(None).format(&mut wire).unwrap();
        for (trial, expected) in [(None, 128 * 1024), (Some("1"), 16 * 1024)] {
            let stream = tokio::io::join(wire.as_slice(), tokio::io::sink());
            let mut input = client(stream, trial).await;
            assert_eq!(input.read_u8().await.unwrap(), b'a');
            let read = wire.len() - input.socket.get_ref().reader().len();
            assert_eq!(read, expected);
            println!("opt_in={} first_read_bytes={read}", trial.is_some());
            let mut received = vec![0; payload.len()];
            input.read_exact(&mut received).await.unwrap();
            assert!(received == payload);
            assert_eq!(input.read(&mut [0]).await.unwrap(), 0);
        }
    }

    fn binary_message(mut body: Bytes, split: Option<usize>) -> Vec<u8> {
        let mut wire = Vec::new();
        let last = if let Some(at) = split {
            Frame::message(body.split_to(at), OpCode::Data(Data::Binary), false)
                .format(&mut wire)
                .unwrap();
            Frame::ping(Bytes::new()).format(&mut wire).unwrap();
            Data::Continue
        } else {
            Data::Binary
        };
        Frame::message(body, OpCode::Data(last), true)
            .format(&mut wire)
            .unwrap();
        wire
    }

    #[tokio::test]
    async fn forward_buffer_limits_whole_and_fragmented_messages() {
        const LIMIT: usize = 1024 * 1024;
        const SPLIT: usize = 16 * 1024 + 1;
        let mut bytes = vec![2; LIMIT + 1];
        bytes[..SPLIT].fill(1);
        let bytes = Bytes::from(bytes);
        for size in [LIMIT, LIMIT + 1] {
            for split in [None, Some(SPLIT)] {
                let wire = binary_message(bytes.slice(..size), split);
                for trial in [None, Some("1")] {
                    let stream = tokio::io::join(wire.as_slice(), tokio::io::sink());
                    let mut input = client(stream, trial).await;
                    let next = std::future::poll_fn(|cx| input.poll_message(cx))
                        .now_or_never()
                        .expect("all frame bytes are available");
                    if size == LIMIT {
                        assert!(next.unwrap().unwrap() == bytes.slice(..size));
                    } else {
                        let Err(error) = next else {
                            panic!("accepted {size} bytes with split {split:?}");
                        };
                        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
                        assert!(matches!(
                            error.downcast::<tungstenite::Error>(),
                            Ok(tungstenite::Error::Capacity(CapacityError::MessageTooLong {
                                size: actual, max_size: LIMIT
                            })) if actual == size
                        ));
                    }
                }
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn forward_buffer_stalls_the_sender_until_the_reader_drains() {
        for trial in [None, Some("1")] {
            // The pipe holds just one of these three binary frames.
            let (stream, mut peer) = tokio::io::duplex(6);
            let mut input = client(stream, trial).await;
            let mut send = std::pin::pin!(peer.write_all(b"\x82\x04abcd\x82\x04efgh\x82\x04ijkl"));
            let mut received = [0; 12];
            let transfer = async {
                assert!(send.as_mut().now_or_never().is_none());
                input.read_exact(&mut received[..1]).await.unwrap();
                assert!(send.as_mut().now_or_never().is_none());
                // Reading the rest of the first message must leave the second in the pipe.
                input.read_exact(&mut received[1..4]).await.unwrap();
                assert!(send.as_mut().now_or_never().is_none());
                let (sent, read) = tokio::join!(send, input.read_exact(&mut received[4..]));
                sent.unwrap();
                read.unwrap();
            };
            tokio::time::timeout(Duration::from_secs(1), transfer)
                .await
                .unwrap();
            assert_eq!(&received, b"abcdefghijkl");
        }
    }

    #[tokio::test]
    async fn a_sign_in_is_kept_for_its_owner_alone() {
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("sign-ins/home.example.com.json");
        let kept = Kept {
            access_token: "a".into(),
            expires_at: 1,
            refresh_token: "r".into(),
        };
        let lock = Locked::take(&file).await.unwrap();
        assert!(lock.read().unwrap().is_none());
        lock.keep(Some(&kept)).unwrap();
        assert_eq!(lock.read().unwrap().unwrap().refresh_token, "r");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode();
            assert_eq!(mode(&file) & 0o777, 0o600);
            assert_eq!(mode(file.parent().unwrap()) & 0o777, 0o700);
        }
        lock.keep(None).unwrap();
        assert!(!file.exists());
    }

    #[test]
    fn a_refusal_is_words_for_a_terminal() {
        assert_eq!(refused("407", "x"), ForwardError::SignedOut);
        let said = |words| refused("403", words).to_string();
        assert_eq!(said("no\x1b[31m such\n"), "no[31m such");
        assert_eq!(said("<html>"), "the relay answered 403");
    }
}
