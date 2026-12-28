//! The machine's end.

use std::{io, net::IpAddr, sync::Arc, time::Duration};

use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use http::HeaderValue;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use rcgen::PublicKeyData;
use rustls::pki_types::PrivatePkcs8KeyDer;
use tokio::{
    io::{AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::{mpsc, oneshot, watch},
    time::{Instant, timeout},
};
use tokio_rustls::{TlsAcceptor, server::TlsStream};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{self, handshake},
};
use tunnel_connector::{Door, LoopbackOrigin};

use crate::{
    ALPN, Answer, Approved, EXPORTER, FIRST, FIRST_READ, Fingerprint, Hello, LARGE_FRAME,
    MOST_HERE, PATH, Refusal, Store, ask,
    direct::{Bounds, Handshake, Inside, Place, Visit},
    invite::MOST_DIRECT,
    link::{self, Io},
    pass::{Expected, PASS, PassKey, whose},
    pass_on::Service,
    provider, read_frame,
    room::{Guest, Room},
    share::{FEW_FILES, Shares},
    to_sign, write_frame,
};

/// For the request that a connection begins with.  A relay has all of it
/// before it opens one.
pub(crate) const ASK: Duration = Duration::from_secs(5);
/// For each of TLS and the hello, from someone unknown.
const STEP: Duration = Duration::from_secs(15);
/// The same with no relay between, where it holds one of a few turns.
const STEP_DIRECTLY: Duration = Duration::from_secs(5);
/// Allow the direct peer to finish its WebSocket close after HTTP/2 ends.
const CLOSE_DIRECTLY: Duration = Duration::from_millis(500);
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

/// Dropping direct TCP with the app's last writes unread can reset it
/// before the app sees HTTP/2 close. After TLS shutdown, wait for the
/// WebSocket close underneath it. Deliver no more bytes to the service.
async fn close_directly(mut tls: TlsStream<impl Io>) {
    let close = async {
        let _ = tls.shutdown().await;
        let mut remaining = tls.get_mut().0.take(64 * 1024);
        let _ = tokio::io::copy(&mut remaining, &mut tokio::io::sink()).await;
    };
    let _ = timeout(CLOSE_DIRECTLY, close).await;
}

/// How an app's TLS begins, from the header of its request.
fn read_first(header: &HeaderValue) -> Option<Vec<u8>> {
    let first = URL_SAFE_NO_PAD.decode(header).ok()?;
    (first.first() == Some(&0x16)).then_some(first)
}

/// An app that is in by the relay would like to come to the machine itself.
#[derive(Debug)]
pub struct Asked {
    /// The addresses that its computer has.
    pub here: Vec<IpAddr>,
    /// Where it can come, as an address with a port each.
    pub answer: oneshot::Sender<Vec<String>>,
}

/// The connector's temporary listener owner needs the outcome of the
/// welcome, in addition to the address request. No part of this receipt
/// is sent to the app.
#[derive(Debug)]
pub struct PortRequest {
    pub asked: Asked,
    /// Time sampled after the local welcome flush. Closure without a
    /// timestamp cancels the offer.
    pub flushed: oneshot::Receiver<Instant>,
    /// Bound the provisional socket even if the writer stops being polled.
    pub deadline: Instant,
}

#[derive(Clone)]
enum Opener {
    Addresses(mpsc::Sender<Asked>),
    Ports(mpsc::Sender<PortRequest>),
}

#[derive(Default)]
struct Offer {
    direct: Vec<String>,
    passing: bool,
    receipt: Option<oneshot::Sender<Instant>>,
}

impl Offer {
    fn welcome(self, tickets: Vec<String>) -> (Answer, Option<oneshot::Sender<Instant>>) {
        let answer = Answer::Welcome {
            zstd: true,
            tickets,
            passing: self.passing,
            direct: self.direct,
        };
        (answer, self.receipt)
    }
}

/// Those that wait at once.
const ASKED: usize = 16;
/// For a port to open.
const OPENS: Duration = Duration::from_millis(500);

/// What a connection that came directly holds until its app is in.
type Turn = (Place, Option<Handshake>);

struct Admission {
    app: Fingerprint,
    unpacks: bool,
    _visit: Option<Visit>,
    direct: Option<Inside>,
}

/// Reserve a temporary listener before publishing a welcome. A stalled
/// write holds it for at most one step and earns no idle time on failure.
async fn send_answer(
    io: &mut (impl AsyncWrite + Unpin),
    answer: &Answer,
    step: Duration,
    place: Option<&Place>,
    receipt: Option<oneshot::Sender<Instant>>,
) -> io::Result<Option<Visit>> {
    let mut visit = match (answer, place) {
        (Answer::Welcome { .. }, Some(place)) => place.reserve()?,
        _ => None,
    };
    timeout(step, write_frame(io, answer)).await??;
    // No await here, but the writer can be preempted between sampling
    // the clock and publishing. Only the send makes the sample visible
    // to the listener owner. A failed write drops the sender instead.
    if let Some(receipt) = receipt {
        let _ = receipt.send(Instant::now());
    }
    if let Some(visit) = &mut visit {
        visit.admit();
    }
    Ok(visit)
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
    pub(crate) before_settings: Option<Arc<tokio::sync::Notify>>,
    pub(crate) room: Room,
    direct: watch::Sender<Vec<String>>,
    /// Who opens a port when an app asks for it.
    opener: watch::Sender<Option<Opener>>,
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
        let mut config = rustls::ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(io::Error::other)?
            .with_no_client_auth()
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
            before_settings: None,
            room: Room::default(),
            direct: watch::Sender::default(),
            opener: watch::Sender::default(),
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

    /// From now on, what apps ask that are in by the relay and would like to
    /// come to this machine itself.  Nobody else hears of the answers.
    pub fn asked(&self) -> mpsc::Receiver<Asked> {
        let (opener, asked) = mpsc::channel(ASKED);
        self.opener.send_replace(Some(Opener::Addresses(opener)));
        asked
    }

    /// Like [`Self::asked`], with a receipt for each local welcome flush.
    /// A temporary port must stay provisional until it has this receipt.
    pub fn requested_ports(&self) -> mpsc::Receiver<PortRequest> {
        let (opener, asked) = mpsc::channel(ASKED);
        self.opener.send_replace(Some(Opener::Ports(opener)));
        asked
    }

    /// How many connections of apps came to this machine itself and are open.
    #[must_use]
    pub fn inside_directly(&self) -> usize {
        self.bounds.count_inside()
    }

    /// Where an app at `here` can come now, and whether only now.
    async fn direct_for(&self, here: Option<Vec<String>>) -> Offer {
        let kept = self.direct.borrow().clone();
        let opener = self.opener.borrow().clone();
        let (true, Some(here), Some(opener)) = (kept.is_empty(), here, opener) else {
            return Offer {
                direct: kept,
                ..Offer::default()
            };
        };
        let here = here.iter().take(MOST_HERE);
        let here: Vec<IpAddr> = here.filter_map(|ip| ip.parse().ok()).collect();
        if here.is_empty() {
            return Offer::default();
        }
        let (answer, answered) = oneshot::channel();
        // The app waits for its welcome meanwhile, and does well without.
        let asked = Asked { here, answer };
        let receipt = match opener {
            Opener::Addresses(sender) => {
                if sender.try_send(asked).is_err() {
                    return Offer::default();
                }
                None
            }
            Opener::Ports(sender) => {
                let (receipt, flushed) = oneshot::channel();
                let request = PortRequest {
                    asked,
                    flushed,
                    deadline: Instant::now() + OPENS + STEP,
                };
                if sender.try_send(request).is_err() {
                    return Offer::default();
                }
                Some(receipt)
            }
        };
        match timeout(OPENS, answered).await {
            Ok(Ok(direct)) if !direct.is_empty() => Offer {
                direct,
                passing: true,
                receipt,
            },
            _ => Offer::default(),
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
            let_in = self.let_in(io, step, direct.as_ref().map(|(place, _)| place)) => let_in,
        };
        let (mut tls, admitted) = match let_in {
            Ok(found) => found,
            Err(ended) => return ended,
        };
        let app = admitted.app;
        guest.is(app);
        // Admission now holds the visit and the inside permits.
        drop(direct);
        let Ok(host) = HeaderValue::try_from(hostname) else {
            return Ended::Failed(io::ErrorKind::InvalidInput.into());
        };
        let service = Service::new(self.origin, host, admitted.unpacks, self.shares.of(app));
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
            TokioIo::new(&mut tls),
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
        if admitted.direct.is_some() && matches!(ended, Ended::Closed) {
            // Keep the admission permits while the two ends close.
            tokio::join!(service.end(), close_directly(tls));
        } else {
            drop(tls);
            service.end().await;
        }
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
        place: Option<&Place>,
    ) -> Result<(TlsStream<S>, Admission), Ended> {
        let in_time = |_| Ended::Failed(io::ErrorKind::TimedOut.into());
        let mut tls = timeout(step, self.tls.accept(io))
            .await
            .map_err(in_time)?
            .map_err(Ended::Failed)?;
        let mut hello: Hello = timeout(step, read_frame(&mut tls))
            .await
            .map_err(in_time)?
            .map_err(Ended::Failed)?;
        let exported = tls
            .get_ref()
            .1
            .export_keying_material([0; 32], EXPORTER, None)
            .map_err(|error| Ended::Failed(io::Error::other(error)))?;
        let (unpacks, here) = (hello.zstd, hello.here.take().filter(|_| place.is_none()));
        let app = self.check(&exported, hello).await;
        // A client can retire its working relay after a welcome. Check the
        // existing limits first, keeping the same close on a full machine.
        let inside = match app {
            Ok(app) if place.is_some() => Some(self.bounds.inside(app).ok_or(Ended::Crowded)?),
            _ => None,
        };
        let (answer, receipt) = match app {
            Ok(app) => {
                // Finish potentially slow storage work before asking the
                // owner to bind a provisional listener.
                let tickets = self.tickets(app).await;
                self.direct_for(here).await.welcome(tickets)
            }
            Err(why) => (Answer::Refused { why }, None),
        };
        let visit = send_answer(&mut tls, &answer, step, place, receipt)
            .await
            .map_err(Ended::Failed)?;
        match app {
            Ok(app) => Ok((
                tls,
                Admission {
                    app,
                    unpacks,
                    _visit: visit,
                    direct: inside,
                },
            )),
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

    async fn check(&self, exported: &[u8; 32], hello: Hello) -> Result<Fingerprint, Refusal> {
        let key = URL_SAFE_NO_PAD
            .decode(&hello.key)
            .map_err(|_| Refusal::BadHello)?;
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

#[cfg(test)]
mod tests {
    use tokio::io::{BufWriter, copy_bidirectional, duplex};
    use tokio::sync::Barrier;

    use super::*;
    use crate::DirectActivity;
    use crate::app::{AppKey, connect};

    fn welcome() -> Answer {
        Offer::default().welcome(Vec::new()).0
    }

    #[tokio::test(start_paused = true)]
    async fn address_only_callers_and_welcome_json_stay_compatible() {
        use serde_json::{json, to_value};

        let directory = tempfile::tempdir().unwrap();
        let origin = LoopbackOrigin::new("127.0.0.1", 3000).unwrap();
        let machine = Machine::open(Store::in_state(directory.path()), origin, |_| {}).unwrap();
        let hints = || Some(vec!["127.0.0.1".to_string()]);
        let at = "127.0.0.1:7443";
        let (plain, receipt) = machine.direct_for(hints()).await.welcome(Vec::new());
        assert!(receipt.is_none());
        assert_eq!(
            to_value(plain).unwrap(),
            json!({"answer":"welcome","zstd":true})
        );

        let mut requests: mpsc::Receiver<Asked> = machine.asked();
        let respond = async {
            let Asked { here, answer } = timeout(STEP, requests.recv()).await.unwrap().unwrap();
            assert_eq!(here, [IpAddr::from([127, 0, 0, 1])]);
            answer.send(vec![at.to_owned()]).unwrap();
        };
        let (offer, ()) = tokio::join!(machine.direct_for(hints()), respond);
        let (temporary, receipt) = offer.welcome(Vec::new());
        assert!(receipt.is_none());
        assert_eq!(
            to_value(temporary).unwrap(),
            json!({
                "answer":"welcome", "zstd":true, "direct":[at], "passing":true
            })
        );

        machine.direct.send_replace(vec![at.to_owned()]);
        let (fixed, receipt) = machine.direct_for(hints()).await.welcome(Vec::new());
        assert!(receipt.is_none());
        let saved = json!({"answer":"welcome", "zstd":true, "direct":[at]});
        assert_eq!(to_value(&fixed).unwrap(), saved);
        assert_eq!(serde_json::from_value::<Answer>(saved).unwrap(), fixed);
    }

    async fn tracked_place() -> (Arc<DirectActivity>, Place) {
        let port = Arc::new(DirectActivity::default());
        let mut place = Bounds::new().place().await;
        place.track(&port);
        (port, place)
    }

    #[tokio::test(start_paused = true)]
    async fn idle_expiry_and_direct_welcome_in_both_orders() {
        for expiry_first in [true, false] {
            let (port, place) = tracked_place().await;
            let at_deadline = Barrier::new(2);
            let expired = Barrier::new(2);
            let (mut writer, mut reader) = duplex(1);
            let publish = async {
                at_deadline.wait().await;
                if expiry_first {
                    expired.wait().await;
                }
                let result =
                    send_answer(&mut writer, &welcome(), STEP_DIRECTLY, Some(&place), None).await;
                drop(writer);
                result
            };
            let expire = async {
                // The owner's last read found no visit. Stop just before
                // deciding whether to drop the listener and its tasks.
                assert!(!port.used_since_last_check());
                at_deadline.wait().await;
                let mut bytes = Vec::new();
                if !expiry_first {
                    // A single byte proves publication has started. The
                    // rest of the frame cannot fit until we drain it.
                    bytes.push(reader.read_u8().await.unwrap());
                }
                assert!(!port.used_since_last_check());
                assert_eq!(port.close_if_idle(), expiry_first);
                if expiry_first {
                    expired.wait().await;
                }
                reader.read_to_end(&mut bytes).await.unwrap();
                bytes
            };
            let (result, bytes) = tokio::join!(publish, expire);
            if expiry_first {
                assert!(matches!(result, Err(e) if e.kind() == io::ErrorKind::ConnectionAborted));
                assert!(bytes.is_empty());
            } else {
                let visit = result.unwrap().unwrap();
                assert_eq!(
                    read_frame::<Answer>(&mut bytes.as_slice()).await.unwrap(),
                    welcome()
                );
                assert!(port.used_since_last_check());
                assert!(!port.close_if_idle());
                drop(visit);
                assert!(!port.close_if_idle());
                assert!(port.used_since_last_check());
                assert!(port.close_if_idle());
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn unfinished_direct_flush_releases_its_hold_without_a_visit() {
        for cancel in [true, false] {
            let (port, place) = tracked_place().await;
            let (writer, _reader) = duplex(1);
            let mut writer = BufWriter::new(writer);
            let answer = welcome();
            let mut write = Box::pin(send_answer(
                &mut writer,
                &answer,
                STEP_DIRECTLY,
                Some(&place),
                None,
            ));
            assert!(futures_util::poll!(&mut write).is_pending());
            assert!(!port.used_since_last_check());
            assert!(!port.close_if_idle());
            if cancel {
                drop(write);
            } else {
                assert!(matches!(write.await, Err(e) if e.kind() == io::ErrorKind::TimedOut));
            }
            assert!(!port.used_since_last_check());
            assert!(port.close_if_idle());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_port_receipt_requires_a_successful_local_welcome_flush() {
        enum Finish {
            Cancel,
            Disconnect,
            Timeout,
            Flush,
        }

        let directory = tempfile::tempdir().unwrap();
        let origin = LoopbackOrigin::new("127.0.0.1", 3000).unwrap();
        let machine = Machine::open(Store::in_state(directory.path()), origin, |_| {}).unwrap();
        let mut requests = machine.requested_ports();
        for finish in [
            Finish::Cancel,
            Finish::Disconnect,
            Finish::Timeout,
            Finish::Flush,
        ] {
            let start = Instant::now();
            let owner = async {
                let request = timeout(STEP, requests.recv()).await.unwrap().unwrap();
                assert_eq!(request.deadline, start + OPENS + STEP);
                request
                    .asked
                    .answer
                    .send(vec!["127.0.0.1:7443".into()])
                    .unwrap();
                request.flushed
            };
            let (offer, mut flushed) =
                tokio::join!(machine.direct_for(Some(vec!["127.0.0.1".into()])), owner);
            let (answer, receipt) = offer.welcome(Vec::new());
            assert_eq!(
                serde_json::to_value(&answer).unwrap(),
                serde_json::json!({
                    "answer":"welcome", "zstd":true, "direct":["127.0.0.1:7443"], "passing":true
                })
            );
            // The whole frame fits in the buffer. Only flush has to wait.
            let (writer, mut reader) = duplex(1);
            let mut writer = BufWriter::new(writer);
            let mut write = Box::pin(send_answer(&mut writer, &answer, STEP, None, receipt));
            assert!(futures_util::poll!(&mut write).is_pending());
            assert!(matches!(
                flushed.try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            ));
            match finish {
                Finish::Cancel => drop(write),
                Finish::Disconnect => {
                    drop(reader);
                    assert!(write.await.is_err());
                }
                Finish::Timeout => {
                    assert!(matches!(write.await, Err(e) if e.kind() == io::ErrorKind::TimedOut));
                }
                Finish::Flush => {
                    tokio::time::advance(Duration::from_secs(1)).await;
                    let (sent, received) = timeout(STEP, async {
                        tokio::join!(write, read_frame::<Answer>(&mut reader))
                    })
                    .await
                    .unwrap();
                    assert!(sent.unwrap().is_none());
                    assert_eq!(received.unwrap(), answer);
                    assert_eq!(flushed.try_recv().unwrap(), Instant::now());
                    continue;
                }
            }
            assert!(matches!(
                flushed.try_recv(),
                Err(oneshot::error::TryRecvError::Closed)
            ));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn direct_close_waits_for_the_carrier_but_only_briefly() {
        let directory = tempfile::tempdir().unwrap();
        let store = Store::in_state(directory.path());
        let origin = LoopbackOrigin::new("127.0.0.1", 3000).unwrap();
        let machine = Machine::open(store, origin, |_| {}).unwrap();
        let key = AppKey::generate().unwrap();

        for responds in [true, false] {
            // Carry the real handshake, then control when the carrier ends.
            let (app, mut near) = duplex(1 << 16);
            let (mut far, peer) = duplex(1 << 16);
            let opening = async {
                tokio::try_join!(
                    connect(app, machine.fingerprint(), &key, None, None),
                    machine.tls.accept(peer),
                )
            };
            let (_app, tls) = tokio::select! {
                opened = opening => opened.unwrap(),
                _ = copy_bidirectional(&mut near, &mut far) => panic!("carrier ended early"),
            };
            let started = Instant::now();
            let close = close_directly(tls);
            tokio::pin!(close);
            assert!(
                timeout(Duration::from_millis(10), &mut close)
                    .await
                    .is_err()
            );
            if responds {
                far.shutdown().await.unwrap();
            }
            timeout(Duration::from_secs(1), close).await.unwrap();
            let elapsed = started.elapsed();
            if responds {
                assert!(elapsed < CLOSE_DIRECTLY);
            } else {
                assert!(
                    (CLOSE_DIRECTLY..=CLOSE_DIRECTLY + Duration::from_millis(1)).contains(&elapsed)
                );
            }
        }
    }
}
