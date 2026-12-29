//! The machine's end.

use std::{
    io,
    net::IpAddr,
    sync::{Arc, OnceLock},
    time::Duration,
};

use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use http::HeaderValue;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use rcgen::PublicKeyData;
use rustls::pki_types::PrivatePkcs8KeyDer;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{mpsc, oneshot, watch},
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, server::TlsStream};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{self, handshake},
};
use tunnel_connector::{Door, LoopbackOrigin};

use crate::{
    ALPN, Answer, Approved, EXPORTER, FIRST, FIRST_READ, Fingerprint, Hello, LARGE_FRAME, PATH,
    Refusal, Store, ask,
    direct::{Bounds, Handshake, Place},
    invite::MOST_DIRECT,
    link::{self, Io},
    pass::{Expected, PASS, PassKey, whose},
    pass_on::Service,
    provider, read_frame,
    room::{Guest, Room},
    share::{FEW_FILES, Shares},
    tls::{AppKeyProof, client_key},
    to_sign, write_frame,
};

/// For the request that a connection begins with.  A relay has all of it
/// before it opens one.
pub(crate) const ASK: Duration = Duration::from_secs(5);
/// For each of TLS and the hello, from someone unknown.
const STEP: Duration = Duration::from_secs(15);
/// The same with no relay between, where it holds one of a few turns.
const STEP_DIRECTLY: Duration = Duration::from_secs(5);
/// For an app to read why it was refused.
const LEAVE: Duration = Duration::from_secs(5);
/// How soon a removed app is out.
const CHECK_APPROVAL: Duration = Duration::from_secs(3);
/// An app that is gone without a word, such as a phone that lost its network.
const ASK_IF_THERE: Duration = Duration::from_secs(60);

/// What one connection may have on its way to the machine.
const STREAM_WINDOW: u32 = 8 << 20;
const CONNECTION_WINDOW: u32 = 16 << 20;
const STREAMS: u32 = 256;
/// What an app gets with each connection.  It needs one for each time that it
/// finds no place at the relay.
const TICKETS: usize = 8;

/// How an app's TLS begins, from the header of its request.
fn read_first(header: &HeaderValue) -> Option<Vec<u8>> {
    let first = URL_SAFE_NO_PAD.decode(header).ok()?;
    (first.first() == Some(&0x16)).then_some(first)
}

/// What a connection that came directly holds until its app is in.
type Turn = (Place, Option<Handshake>);

/// An app asked this machine to take a connection itself for a while.
pub struct Ask {
    /// Where the app is on its networks.
    pub here: Vec<String>,
    /// Where this machine then takes those connections.
    pub reply: oneshot::Sender<Vec<String>>,
}

/// How long an app waits for that answer.
const OFFER: Duration = Duration::from_secs(2);
/// As many addresses as an app may name.
const MOST_HERE: usize = 32;

/// Addresses an app may name, and no others.
fn nearby(here: &[String]) -> Vec<String> {
    here.iter()
        .filter(|address| address.parse::<IpAddr>().is_ok())
        .take(MOST_HERE)
        .cloned()
        .collect()
}

/// How a connection ended.
#[derive(Debug)]
pub enum Ended {
    /// It was open, and either side ended it.
    Closed,
    /// Its app was removed.
    Removed(Fingerprint),
    /// The machine let it no further.
    Refused(Refusal),
    /// It broke before anyone was let in.  A relay that changes a byte ends
    /// here too.
    Failed(io::Error),
    /// Others came, and this one had been there the longest: of its app, or
    /// of those that had not shown who they are.
    Crowded,
}

/// Takes connections of the apps it approved, and no others.
pub struct Machine {
    tls: TlsAcceptor,
    store: Store,
    fingerprint: Fingerprint,
    origin: LoopbackOrigin,
    #[cfg(test)]
    pub(crate) before_welcome: Option<Arc<tokio::sync::Barrier>>,
    #[cfg(test)]
    pub(crate) before_settings: Option<Arc<tokio::sync::Notify>>,
    pub(crate) room: Room,
    direct: watch::Sender<Vec<String>>,
    passing: watch::Sender<Vec<String>>,
    asks: OnceLock<mpsc::Sender<Ask>>,
    expected: Expected,
    bounds: Bounds,
    shares: Shares,
    let_in: Arc<dyn Fn(&Approved) + Send + Sync>,
}

impl std::fmt::Debug for Machine {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Machine")
            .field("fingerprint", &self.fingerprint)
            .field("origin", &self.origin)
            .finish_non_exhaustive()
    }
}

impl Machine {
    /// With the key in `store`, made when there is none.  Whoever is let in
    /// reaches `origin`, whatever a relay says.  `let_in` hears of each app
    /// that used an invite, at least once: those that an earlier run let in
    /// and could not say are said here.
    ///
    /// # Errors
    /// A key or directory that cannot be used.
    pub fn open(
        store: Store,
        origin: LoopbackOrigin,
        let_in: impl Fn(&Approved) + Send + Sync + 'static,
    ) -> io::Result<Self> {
        let key = store.key()?;
        // Apps know the key.  Names and dates mean nothing here.
        let certificate = rcgen::CertificateParams::default()
            .self_signed(&key)
            .map_err(io::Error::other)?;
        let private = PrivatePkcs8KeyDer::from(key.serialize_der());
        let provider = provider();
        let client_verifier = AppKeyProof(provider.signature_verification_algorithms);
        let mut config = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(io::Error::other)?
            .with_client_cert_verifier(Arc::new(client_verifier))
            .with_single_cert(vec![certificate.der().clone()], private.into())
            .map_err(io::Error::other)?;
        config.alpn_protocols = vec![ALPN.to_vec()];
        // Every connection proves both keys anew.
        config.send_tls13_tickets = 0;
        config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        for app in store.unannounced()? {
            let_in(&app);
            store.announced(&app)?;
        }
        Ok(Self {
            tls: TlsAcceptor::from(Arc::new(config)),
            fingerprint: Fingerprint::of(&key.subject_public_key_info()),
            store,
            origin,
            #[cfg(test)]
            before_welcome: None,
            #[cfg(test)]
            before_settings: None,
            room: Room::default(),
            direct: watch::Sender::default(),
            passing: watch::Sender::default(),
            asks: OnceLock::new(),
            expected: Expected::new(),
            bounds: Bounds::new(),
            shares: Shares::new(FEW_FILES),
            let_in: Arc::new(let_in),
        })
    }

    /// The program may open so many files, or as many as it likes.  The apps
    /// share a part of them, and until this is said, a part of the 256 that
    /// macOS allows.
    #[must_use]
    pub fn with_files(mut self, files: Option<u64>) -> Self {
        let files = files.and_then(|files| usize::try_from(files).ok());
        self.shares = Shares::new(files.unwrap_or(usize::MAX));
        self
    }

    #[must_use]
    pub const fn fingerprint(&self) -> Fingerprint {
        self.fingerprint
    }

    #[cfg(test)]
    pub(crate) const fn origin(&self) -> LoopbackOrigin {
        self.origin
    }

    /// Remember the machine's public name for the invites to come.
    ///
    /// # Errors
    /// A directory that cannot be used.
    pub async fn at(&self, hostname: &str) -> io::Result<()> {
        let (store, hostname) = (self.store.clone(), hostname.to_owned());
        tokio::task::spawn_blocking(move || store.set_hostname(&hostname))
            .await
            .map_err(io::Error::other)?
    }

    /// Tell the apps that are let in from now on, and those with an invite,
    /// where the machine itself takes connections.  The relay never hears it.
    ///
    /// # Errors
    /// A directory that cannot be used.
    pub async fn at_directly(&self, mut direct: Vec<String>) -> io::Result<()> {
        direct.truncate(MOST_DIRECT);
        self.direct.send_replace(direct.clone());
        let store = self.store.clone();
        tokio::task::spawn_blocking(move || store.set_direct(&direct))
            .await
            .map_err(io::Error::other)?
    }

    /// Take requests to listen for a while.  Only one listener may.
    pub fn asks(&self) -> Option<mpsc::Receiver<Ask>> {
        let (asks, asked) = mpsc::channel(8);
        self.asks.set(asks).ok().map(|()| asked)
    }

    /// Where it takes those connections until the app asks again, or nowhere.
    pub fn at_passing(&self, mut direct: Vec<String>) {
        direct.truncate(MOST_DIRECT);
        self.passing.send_replace(direct);
    }

    /// The addresses this welcome names, and whether they last only while asked.
    async fn ways(&self, here: Vec<String>) -> (Vec<String>, bool) {
        if !here.is_empty()
            && let Some(asks) = self.asks.get()
        {
            let (reply, answered) = oneshot::channel();
            if asks.send(Ask { here, reply }).await.is_ok()
                && let Ok(Ok(direct)) = timeout(OFFER, answered).await
                && !direct.is_empty()
            {
                return (direct, true);
            }
        }
        let passing = self.passing.borrow().clone();
        if passing.is_empty() {
            (self.direct.borrow().clone(), false)
        } else {
            (passing, true)
        }
    }

    /// What the relay is to know the tickets of this machine's apps by.
    ///
    /// # Errors
    /// Files that cannot be used.
    pub async fn door(&self) -> io::Result<Door> {
        let store = self.store.clone();
        tokio::task::spawn_blocking(move || store.door())
            .await
            .map_err(io::Error::other)?
    }

    /// None when they cannot be made now: an app can do without.
    async fn tickets(&self, app: Fingerprint) -> Vec<String> {
        let store = self.store.clone();
        let made = tokio::task::spawn_blocking(move || store.tickets(app, TICKETS)).await;
        let tickets = made.ok().and_then(Result::ok).unwrap_or_default();
        tickets
            .iter()
            .map(|it| URL_SAFE_NO_PAD.encode(it))
            .collect()
    }

    /// Serve one connection that begins with a request for the WebSocket at
    /// [`crate::PATH`].
    pub async fn serve_websocket(&self, io: impl Io + 'static, hostname: &str) -> Ended {
        let guest = self.room.enter();
        let (mut first, mut pass) = (Vec::new(), None);
        let accepting = tokio_tungstenite::accept_hdr_async_with_config(
            io,
            |request: &handshake::server::Request, mut answer: handshake::server::Response| {
                if let Some(read) = request.headers().get(FIRST).and_then(read_first) {
                    first = read;
                    pass = request.headers().get(PASS).cloned();
                    let said = HeaderValue::from_static(FIRST_READ);
                    answer.headers_mut().insert(FIRST, said);
                }
                Ok(answer)
            },
            Some(link::limits()),
        );
        let accepted = tokio::select! {
            () = guest.has_to_leave() => return Ended::Crowded,
            accepted = timeout(ASK, accepting) => accepted,
        };
        match accepted {
            Ok(Ok(socket)) => {
                let known = match pass {
                    Some(pass) => self.whose(pass, &first).await,
                    None => None,
                };
                guest.came(known);
                self.sealed(socket, first, hostname, &guest, None).await
            }
            Ok(Err(error)) => Ended::Failed(io::Error::other(error)),
            Err(_) => Ended::Failed(io::ErrorKind::TimedOut.into()),
        }
    }

    /// Room for one more connection that comes to this machine itself.  While
    /// there is none, none is to be accepted.
    pub async fn place(&self) -> Place {
        let place = self.bounds.place().await;
        self.room.time_to_ask().await;
        place
    }

    /// The same for one that came to this machine itself, at `address`.  Whoever
    /// has no pass of an app or an invite hears nothing at all: not that this
    /// is a machine, and not its key, by which it could be known again in
    /// another place.
    ///
    /// The connection counts from this call on, not from when it is polled.
    pub fn serve_directly<S: Io + 'static>(
        self: &Arc<Self>,
        place: Place,
        mut io: S,
        address: String,
    ) -> impl Future<Output = Ended> + Send + use<S> {
        let (machine, guest) = (self.clone(), self.room.enter_directly());
        async move {
            let expected = tokio::select! {
                () = guest.has_to_leave() => Err(Ended::Crowded),
                expected = machine.expected(&mut io, &guest) => expected.map_err(Ended::Failed),
            };
            let ended = match expected {
                Ok((first, handshake)) => {
                    let role = tungstenite::protocol::Role::Server;
                    let limits = Some(link::limits());
                    let socket = WebSocketStream::from_raw_socket(io, role, limits).await;
                    let turn = Some((place, handshake));
                    return machine.sealed(socket, first, &address, &guest, turn).await;
                }
                Err(ended) => ended,
            };
            // The place is free once the connection is closed.
            drop(io);
            drop(place);
            ended
        }
    }

    /// How the TLS begins of one that came directly, once it has its turn.
    /// All others are closed without a word, whatever was wrong with them.
    async fn expected(
        &self,
        io: &mut impl Io,
        guest: &Guest,
    ) -> io::Result<(Vec<u8>, Option<Handshake>)> {
        let request = timeout(ASK, ask::read(io)).await??;
        guest.may_be_expected();
        let headers = request.headers();
        let decoded = |name| {
            headers
                .get(name)
                .and_then(|it| URL_SAFE_NO_PAD.decode(it).ok())
        };
        let first = headers.get(FIRST).and_then(read_first).unwrap_or_default();
        let pass = decoded(PASS).unwrap_or_default();
        let known = self.expected.now(&self.store).await;
        let from = whose(&pass, &first, &known);
        // No app of ours is a web page, and every page on this computer or its
        // network can ask here.
        let of_a_page = headers.contains_key(http::header::ORIGIN);
        let from = from.filter(|_| request.uri().path() == PATH && !of_a_page);
        let from = from
            .filter(|it| self.bounds.first_time(it.id, &first, &known))
            .ok_or(io::ErrorKind::PermissionDenied)?;
        let turn = if from.past {
            guest.is_past();
            if !self.bounds.past() {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            None
        } else {
            guest.came(Some(from.id));
            // An app says nothing more before it has the answer, so whatever is
            // read meanwhile, its end most of all, is nobody to wait for.
            let turn = tokio::select! {
                turn = self.bounds.handshake(from.id) => turn,
                _ = io.read_u8() => None,
            };
            Some(turn.ok_or(io::ErrorKind::PermissionDenied)?)
        };
        timeout(ASK, ask::answer(io, &request)).await??;
        Ok((first, turn))
    }

    /// What follows the request, after the `first` bytes that came with it.
    async fn sealed<S: Io + 'static>(
        &self,
        socket: WebSocketStream<S>,
        first: Vec<u8>,
        hostname: &str,
        guest: &Guest,
        direct: Option<Turn>,
    ) -> Ended {
        let (read, write) = tokio::io::split(link::stream(socket));
        let read = io::Cursor::new(first).chain(read);
        self.serve(tokio::io::join(read, write), hostname, guest, direct)
            .await
    }

    /// Serve one connection that begins with TLS, for a relay that passes it
    /// on by its server name alone.
    pub async fn serve_tls(&self, io: impl Io + 'static, hostname: &str) -> Ended {
        let guest = self.room.enter();
        guest.came(None);
        self.serve(io, hostname, &guest, None).await
    }

    async fn serve(
        &self,
        io: impl Io + 'static,
        hostname: &str,
        guest: &Guest,
        direct: Option<Turn>,
    ) -> Ended {
        let step = if direct.is_some() {
            STEP_DIRECTLY
        } else {
            STEP
        };
        let let_in = tokio::select! {
            () = guest.has_to_leave() => return Ended::Crowded,
            let_in = self.let_in(io, step) => let_in,
        };
        let (tls, app, unpacks) = match let_in {
            Ok(found) => found,
            Err(ended) => return ended,
        };
        guest.is(app);
        // It gives back what it had to arrive with, and is counted here.
        let inside = direct.map(|_| self.bounds.inside(app));
        if matches!(inside, Some(None)) {
            return Ended::Crowded;
        }
        let Ok(host) = HeaderValue::try_from(hostname) else {
            return Ended::Failed(io::ErrorKind::InvalidInput.into());
        };
        let service = Service::new(self.origin, host, unpacks, self.shares.of(app));
        let _guard = service.guard();
        let mut http = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
        http.timer(TokioTimer::new())
            .initial_stream_window_size(STREAM_WINDOW)
            .initial_connection_window_size(CONNECTION_WINDOW)
            .max_send_buf_size(1 << 20)
            .max_frame_size(LARGE_FRAME)
            .max_concurrent_streams(STREAMS)
            .keep_alive_interval(ASK_IF_THERE)
            .keep_alive_timeout(ASK_IF_THERE)
            .enable_connect_protocol();
        #[cfg(test)]
        if let Some(resume) = &self.before_settings {
            resume.notified().await;
        }
        let connection = http.serve_connection(
            TokioIo::new(tls),
            service_fn(|request| {
                let service = service.clone();
                async move { Ok::<_, std::convert::Infallible>(service.pass_on(request).await) }
            }),
        );
        let ended = tokio::select! {
            _ = connection => Ended::Closed,
            () = self.until_removed(app) => Ended::Removed(app),
            () = guest.has_to_leave() => Ended::Crowded,
        };
        service.end().await;
        ended
    }

    /// The app or invite that a pass is of, if this machine knows it.
    async fn whose(&self, pass: HeaderValue, first: &[u8]) -> Option<Fingerprint> {
        let pass = URL_SAFE_NO_PAD.decode(pass).ok()?;
        let known = self.expected.now(&self.store).await;
        whose(&pass, first, &known)
            .filter(|it| !it.past)
            .map(|it| it.id)
    }

    async fn until_removed(&self, app: Fingerprint) {
        loop {
            tokio::time::sleep(CHECK_APPROVAL).await;
            // Files that cannot be read now say nothing about the app.
            if matches!(self.approved(app).await, Ok(false)) {
                return;
            }
        }
    }

    async fn approved(&self, app: Fingerprint) -> io::Result<bool> {
        let store = self.store.clone();
        tokio::task::spawn_blocking(move || store.is_approved(app))
            .await
            .map_err(io::Error::other)?
    }

    /// TLS, and an app that proves a key this machine approved.
    async fn let_in<S: Io + 'static>(
        &self,
        io: S,
        step: Duration,
    ) -> Result<(TlsStream<S>, Fingerprint, bool), Ended> {
        let in_time = |_| Ended::Failed(io::ErrorKind::TimedOut.into());
        let mut tls = timeout(step, self.tls.accept(io))
            .await
            .map_err(in_time)?
            .map_err(Ended::Failed)?;
        let session = tls.get_ref().1;
        if session.alpn_protocol() != Some(ALPN) {
            return Err(Ended::Failed(io::Error::other(
                "sealed mutual TLS ALPN required",
            )));
        }
        let certificate = session
            .peer_certificates()
            .and_then(|certs| certs.first())
            .ok_or_else(|| Ended::Failed(io::Error::other("sealed client certificate required")))?;
        let tls_key =
            client_key(certificate).map_err(|error| Ended::Failed(io::Error::other(error)))?;
        let hello: Hello = timeout(step, read_frame(&mut tls))
            .await
            .map_err(in_time)?
            .map_err(Ended::Failed)?;
        let exported = tls
            .get_ref()
            .1
            .export_keying_material([0; 32], EXPORTER, None)
            .map_err(|error| Ended::Failed(io::Error::other(error)))?;
        let unpacks = hello.zstd;
        let here = nearby(&hello.here);
        let app = self.check(&exported, &tls_key, hello).await;
        let (direct, passing) = match &app {
            Ok(_) => self.ways(here).await,
            Err(_) => (Vec::new(), false),
        };
        let answer = match app {
            Ok(app) => Answer::Welcome {
                zstd: true,
                tickets: self.tickets(app).await,
                direct,
                passing,
            },
            Err(why) => Answer::Refused { why },
        };
        #[cfg(test)]
        if let Some(ready) = &self.before_welcome {
            ready.wait().await;
        }
        timeout(step, write_frame(&mut tls, &answer))
            .await
            .map_err(in_time)?
            .map_err(Ended::Failed)?;
        match app {
            Ok(app) => Ok((tls, app, unpacks)),
            Err(why) => {
                // An end that leaves while the app still writes can take the
                // answer with it.
                let leave = async {
                    let _ = tls.shutdown().await;
                    let _ = tokio::io::copy(&mut tls, &mut tokio::io::sink()).await;
                };
                let _ = timeout(LEAVE, leave).await;
                Err(Ended::Refused(why))
            }
        }
    }

    async fn check(
        &self,
        exported: &[u8; 32],
        tls_key: &[u8],
        hello: Hello,
    ) -> Result<Fingerprint, Refusal> {
        let key = URL_SAFE_NO_PAD
            .decode(&hello.key)
            .map_err(|_| Refusal::BadHello)?;
        if key != tls_key {
            return Err(Refusal::BadHello);
        }
        let signature = URL_SAFE_NO_PAD
            .decode(&hello.signature)
            .map_err(|_| Refusal::BadHello)?;
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &key)
            .verify(&to_sign(exported), &signature)
            .map_err(|_| Refusal::BadHello)?;
        let (app, pass) = (Fingerprint::of(&key), PassKey::of(&key));
        match self.approved(app).await {
            Ok(true) => {
                let store = self.store.clone();
                // Without it the app does well by the relay.
                let known = tokio::task::spawn_blocking(move || store.know_pass(app, &pass));
                if matches!(known.await, Ok(Ok(true))) {
                    self.expected.changed();
                }
                return Ok(app);
            }
            Ok(false) => {}
            Err(_) => return Err(Refusal::Unavailable),
        }
        let Some(secret) = hello.invite else {
            return Err(Refusal::NotApproved);
        };
        let (store, name) = (self.store.clone(), hello.name.unwrap_or_default());
        let let_in = self.let_in.clone();
        // It goes on when this connection has to leave, so that no app gets in
        // without a word.
        let redeem = move || {
            let approved = store.redeem(&secret, app, &pass, &name)?;
            if let Some(app) = &approved {
                let_in(app);
                // Said twice is better than not said.
                let _ = store.announced(app);
            }
            Ok::<_, io::Error>(approved)
        };
        match tokio::task::spawn_blocking(redeem).await {
            Ok(Ok(Some(_))) => {
                self.expected.changed();
                Ok(app)
            }
            // Another connection of the same app may have used it meanwhile.
            Ok(Ok(None)) => match self.approved(app).await {
                Ok(true) => Ok(app),
                Ok(false) => Err(Refusal::InviteInvalid),
                Err(_) => Err(Refusal::Unavailable),
            },
            _ => Err(Refusal::Unavailable),
        }
    }
}
