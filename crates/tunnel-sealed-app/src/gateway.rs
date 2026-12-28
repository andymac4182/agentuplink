//! One machine's address on this device, and the sealed connections behind
//! it.
//!
//! Requests and WebSockets each have a connection of their own: on one, a
//! small message would wait behind whatever a large download has already put
//! on the wire.

use std::{
    convert::Infallible,
    io,
    sync::Arc,
    time::{Duration, SystemTime},
};

use bytes::Bytes;
use futures_util::{
    FutureExt,
    future::{BoxFuture, Shared},
};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Empty, combinators::BoxBody};
use hyper::{body::Incoming, service::service_fn, upgrade::OnUpgrade};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::{
    net::TcpStream,
    sync::{Semaphore, mpsc, oneshot, watch},
    time::{Instant, MissedTickBehavior},
};
use tokio_tungstenite::tungstenite::{Error as WsError, handshake::derive_accept_key};
use tokio_util::sync::CancellationToken;
use tunnel_sealed::{
    Fingerprint, Invite, Refusal,
    app::{self, AppKey, Connection},
};

use crate::{
    dial,
    door::{Address, Door},
    machines::Failure,
    tickets::Tickets,
};

const OPEN_TIMEOUT: Duration = Duration::from_secs(15);
/// One setup and one welcome budget, shared across all redials of an Open.
const TOTAL_OPEN_TIMEOUT: Duration = Duration::from_secs(30);
/// An app that comes back after this gets a new address and new connections.
/// Its old ones are likely gone without a word, and somebody else had time to
/// take the port.
pub(crate) const LONG_AWAY: Duration = Duration::from_secs(10);
/// How long the address answers while the app is away and asks nothing.  One
/// that reads an answer aloud goes on asking.
const QUIET: Duration = Duration::from_secs(3);
/// Local connections at once.
const MOST_LOCAL: usize = 128;

type Body = BoxBody<Bytes, io::Error>;

/// Why no connection came about.
#[derive(Clone, Debug)]
pub(crate) struct Failed {
    pub(crate) failure: Failure,
    /// This dial failed before the app could send its invitation. A lost
    /// welcome is also Unreachable, but the machine may have let us in.
    pub(crate) before_send: bool,
    /// For the app's own log: nobody can look at the relay to see.
    pub(crate) detail: Arc<str>,
}

impl Failed {
    pub(crate) fn new(failure: Failure, detail: impl std::fmt::Display) -> Self {
        let detail = detail.to_string().into();
        Self {
            failure,
            before_send: false,
            detail,
        }
    }

    fn unreachable(detail: impl std::fmt::Display) -> Self {
        Self::new(Failure::Unreachable, detail)
    }

    fn refused(connection: &Connection, error: &io::Error) -> Self {
        let failure = match connection.refusal() {
            Some(Refusal::NotApproved) => Failure::NotApproved,
            Some(Refusal::InviteInvalid) => Failure::LinkInvalid,
            _ => Failure::Unreachable,
        };
        match connection.refusal() {
            Some(why) => Self::new(failure, why),
            None => Self::new(failure, error),
        }
    }
}

pub(crate) struct Options {
    /// Of the machine, in the file of tickets.
    pub(crate) id: String,
    pub(crate) hostname: String,
    pub(crate) machine: Fingerprint,
    pub(crate) key: AppKey,
    /// Lets the app in where it is new, with the name people will see.
    pub(crate) invite: Option<(Invite, String)>,
    pub(crate) tickets: Tickets,
    pub(crate) tls: Arc<rustls::ClientConfig>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Lane {
    Requests,
    Sockets,
}

#[derive(Clone)]
struct Opened {
    number: u64,
    connection: Connection,
    /// All callers share the same deadline, including the one that warms
    /// the socket lane before the first WebSocket arrives.
    ready: Shared<BoxFuture<'static, Result<(), Failed>>>,
}

impl Opened {
    fn new(number: u64, connection: Connection, lane: Lane, stop: CancellationToken) -> Self {
        let waiting = connection.clone();
        let ready = async move {
            let progress = async {
                match lane {
                    Lane::Requests => waiting.welcomed().await,
                    // This requires both the welcome and the peer's SETTINGS.
                    Lane::Sockets => waiting.takes_websockets().await,
                }
            };
            tokio::select! {
                () = stop.cancelled() => Err(Failed::unreachable("put away")),
                result = tokio::time::timeout(OPEN_TIMEOUT, progress) => {
                    result.map_err(Failed::unreachable)?
                        .map_err(|error| Failed::refused(&waiting, &error))
                }
            }
        }
        .boxed()
        .shared();
        Self {
            number,
            connection,
            ready,
        }
    }

    fn over(&self) -> bool {
        self.connection.http.is_closed() || matches!(self.ready.peek(), Some(Err(_)))
    }
}

type Opening = Shared<BoxFuture<'static, Result<Opened, Failed>>>;

enum Ask {
    Lane(Lane, oneshot::Sender<Opening>),
    /// The connection with this number takes nothing more.
    Lost(Lane, u64),
    Address(oneshot::Sender<Result<Address, Failed>>),
    Away,
    Back,
    Redial,
}

/// Each clone is the same gateway, which goes on until [`Self::close`].
#[derive(Clone)]
pub(crate) struct Gateway {
    asks: mpsc::Sender<Ask>,
    stop: CancellationToken,
    /// A redial retires the cached lanes, including waits for their welcome.
    network: watch::Sender<()>,
}

impl Gateway {
    /// `within` ends this one too.
    pub(crate) async fn start(
        options: Options,
        within: &CancellationToken,
        away: bool,
    ) -> io::Result<Self> {
        let stop = within.child_token();
        let door = Door::new(&stop).await?;
        let (asks, asked) = mpsc::channel(64);
        let gateway = Self {
            asks,
            stop,
            network: watch::Sender::new(()),
        };
        let owner = Owner {
            options: Arc::new(options),
            gateway: gateway.clone(),
            door,
            requests: None,
            sockets: None,
            opened: 0,
            local: Arc::new(Semaphore::new(MOST_LOCAL)),
            use_: watch::Sender::new(Use::default()),
            away: away.then(Away::new),
            let_in: false,
        };
        tokio::spawn(owner.run(asked));
        Ok(gateway)
    }

    pub(crate) fn watch_network(&self) -> watch::Receiver<()> {
        self.network.subscribe()
    }

    /// Where the machine answers, once it lets this app in.
    pub(crate) async fn open(&self) -> Result<Address, Failed> {
        // An earlier network may have delivered the invitation even if the
        // final dial is still in setup when the shared deadline expires.
        tokio::time::timeout(TOTAL_OPEN_TIMEOUT, self.open_across_networks())
            .await
            .map_err(Failed::unreachable)?
    }

    async fn open_across_networks(&self) -> Result<Address, Failed> {
        let mut network = self.watch_network();
        loop {
            // No connection for an app that is not there.
            self.ask(Ask::Address).await??;
            // Only an outstanding Open follows a redial. Never replay a
            // request or cut an upgraded stream that may still be working.
            let welcome = async { self.lane(Lane::Requests).await?.ready.await };
            tokio::select! {
                biased;
                _ = network.changed() => continue,
                ready = welcome => ready?,
            }
            break;
        }
        // A window that comes back wants both, and two at once cost no more
        // time than one.
        let sockets = self.clone();
        tokio::spawn(async move { sockets.lane(Lane::Sockets).await.map(drop) });
        self.ask(Ask::Address).await?
    }

    pub(crate) fn close(&self) {
        self.stop.cancel();
    }

    /// The app is no longer in front.
    pub(crate) async fn away(&self) {
        let _ = self.asks.send(Ask::Away).await;
    }

    /// The app is in front again.
    pub(crate) async fn back(&self) {
        let _ = self.asks.send(Ask::Back).await;
    }

    /// The device is on another network.  What is open may go on, and what is
    /// asked for next gets a new connection.
    pub(crate) async fn redial(&self) {
        let _ = self.asks.send(Ask::Redial).await;
    }

    async fn ask<T>(&self, ask: impl FnOnce(oneshot::Sender<T>) -> Ask) -> Result<T, Failed> {
        let (tell, told) = oneshot::channel();
        let closed = || Failed::unreachable("this machine was put away");
        self.asks.send(ask(tell)).await.map_err(|_| closed())?;
        told.await.map_err(|_| closed())
    }

    async fn lane(&self, lane: Lane) -> Result<Opened, Failed> {
        self.ask(|tell| Ask::Lane(lane, tell)).await?.await
    }

    /// After a request failed: whether it was the connection.
    async fn check(&self, lane: Lane, opened: &mut Opened) {
        if opened.connection.http.ready().await.is_err() {
            let _ = self.asks.send(Ask::Lost(lane, opened.number)).await;
        }
    }
}

/// What the app asks for now.
#[derive(Clone, Copy, Default)]
struct Use {
    requests: usize,
    last: Option<Instant>,
}

struct InUse(watch::Sender<Use>);

impl InUse {
    fn new(told: &watch::Sender<Use>) -> Self {
        told.send_modify(|now| now.requests += 1);
        Self(told.clone())
    }
}

impl Drop for InUse {
    fn drop(&mut self) {
        self.0.send_modify(|now| {
            now.requests -= 1;
            now.last = Some(Instant::now());
        });
    }
}

struct Owner {
    options: Arc<Options>,
    gateway: Gateway,
    door: Door,
    requests: Option<Opening>,
    sockets: Option<Opening>,
    opened: u64,
    local: Arc<Semaphore>,
    use_: watch::Sender<Use>,
    away: Option<Away>,
    /// The machine knows this app now.  An invite works once, so nothing
    /// carries it any more.
    let_in: bool,
}

/// Since when the app is not in front.
#[derive(Clone, Copy)]
struct Away {
    left: Instant,
    /// By the clock on the wall, because the other one stands still while a
    /// phone sleeps.
    since: SystemTime,
    /// When this last ran.
    ran: SystemTime,
}

impl Away {
    fn new() -> Self {
        let now = SystemTime::now();
        Self {
            left: Instant::now(),
            since: now,
            ran: now,
        }
    }

    /// The system stopped the app meanwhile, and may have taken its sockets.
    fn was_stopped(&self) -> bool {
        // A clock that was set back proves nothing.
        !self.ran.elapsed().is_ok_and(|it| it < QUIET)
    }

    fn is_long(&self) -> bool {
        !self.since.elapsed().is_ok_and(|it| it < LONG_AWAY)
    }
}

impl Owner {
    async fn run(mut self, mut asked: mpsc::Receiver<Ask>) {
        let stop = self.gateway.stop.clone();
        let mut quiet = tokio::time::interval(QUIET / 3);
        quiet.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            let listener = self.door.listener.as_ref();
            tokio::select! {
                () = stop.cancelled() => return,
                Some(ask) = asked.recv() => self.answer(ask).await,
                came = async {
                    match listener {
                        Some(listener) => listener.accept().await,
                        None => std::future::pending().await,
                    }
                } => match came {
                    Ok((stream, _)) => self.let_in(stream),
                    Err(_) => {
                        // A system that is short of files, or that took the
                        // port away while the app slept.
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        self.reopen().await;
                    }
                },
                _ = quiet.tick(), if self.away.is_some() => self.rest(),
            }
        }
    }

    async fn answer(&mut self, ask: Ask) {
        match ask {
            Ask::Lane(lane, tell) => {
                let _ = tell.send(self.lane(lane));
            }
            Ask::Lost(lane, number) => {
                let current = self.slot(lane);
                let same = |it: &Opening| matches!(it.peek(), Some(Ok(it)) if it.number == number);
                if current.as_ref().is_some_and(same) {
                    *current = None;
                }
            }
            Ask::Address(tell) => {
                self.look_if_let_in();
                let address = match &self.door.listener {
                    Some(_) => Ok(self.door.address.clone()),
                    None => Err(Failed::unreachable("the app is not in front")),
                };
                let _ = tell.send(address);
            }
            Ask::Away => {
                self.away.get_or_insert_with(Away::new);
            }
            Ask::Back => {
                let Some(away) = self.away.take() else {
                    return;
                };
                if !away.was_stopped() && self.door.listener.is_some() {
                    // It went on all the time, as while it reads aloud.
                } else if away.is_long() {
                    self.redial();
                    self.renew().await;
                } else {
                    self.reopen().await;
                }
            }
            Ask::Redial => self.redial(),
        }
    }

    fn redial(&mut self) {
        self.look_if_let_in();
        self.requests = None;
        self.sockets = None;
        self.gateway.network.send_replace(());
    }

    async fn reopen(&mut self) {
        if self.door.reopen().await.is_err() {
            self.renew().await;
        }
    }

    async fn renew(&mut self) {
        match Door::new(&self.gateway.stop).await {
            Ok(door) => self.door = door,
            // It says so when it is asked for, and the next return tries again.
            Err(_) => self.door.listener = None,
        }
    }

    /// While the app is away: nothing asks for a while, so nobody can either.
    fn rest(&mut self) {
        let now = *self.use_.borrow();
        let Some(away) = &mut self.away else { return };
        away.ran = SystemTime::now();
        let last = now.last.max(Some(away.left));
        if now.requests > 0 || last.is_some_and(|last| last.elapsed() < QUIET) {
            return;
        }
        self.door.listener = None;
        if away.is_long() {
            // They would go on asking the machine whether it is there.
            self.redial();
        }
    }

    fn look_if_let_in(&mut self) {
        let mut lanes = [&self.requests, &self.sockets].into_iter().flatten();
        self.let_in |=
            lanes.any(|lane| matches!(lane.peek(), Some(Ok(it)) if it.connection.is_let_in()));
    }

    const fn slot(&mut self, lane: Lane) -> &mut Option<Opening> {
        match lane {
            Lane::Requests => &mut self.requests,
            Lane::Sockets => &mut self.sockets,
        }
    }

    fn lane(&mut self, lane: Lane) -> Opening {
        if let Some(current) = self.slot(lane) {
            let over = match current.peek() {
                Some(Ok(opened)) => opened.over(),
                Some(Err(_)) => true,
                None => false,
            };
            if !over {
                return current.clone();
            }
        }
        self.look_if_let_in();
        self.opened += 1;
        let number = self.opened;
        let (options, stop) = (self.options.clone(), self.gateway.stop.clone());
        let with_invite = !self.let_in;
        let opening = async move {
            let connection = tokio::select! {
                () = stop.cancelled() => return Err(Failed::unreachable("put away")),
                opened = open(&options, with_invite) => opened?,
            };
            Ok(Opened::new(number, connection, lane, stop))
        }
        .boxed()
        .shared();
        // Drive one bounded wait even if the original caller goes away.
        // Retire only this attempt. A redial may already have replaced it.
        let started = opening.clone();
        let options = self.options.clone();
        let gateway = self.gateway.clone();
        let mut network = gateway.watch_network();
        let drive = async move {
            let Ok(opened) = started.await else { return };
            if opened.ready.await.is_err() {
                let _ = gateway.asks.send(Ask::Lost(lane, number)).await;
                return;
            }
            let stop = gateway.stop;
            let tickets = opened.connection.tickets();
            tokio::select! {
                () = stop.cancelled() => {}
                () = options.tickets.put(&options.id, tickets, stop.clone()) => {}
            }
        };
        tokio::spawn(async move {
            // No need to keep an evicted lane alive for the cache. Requests
            // already using it still own their own copy of the shared wait.
            tokio::select! {
                _ = network.changed() => {}
                () = drive => {}
            }
        });
        *self.slot(lane) = Some(opening.clone());
        opening
    }

    fn let_in(&self, stream: TcpStream) {
        let Ok(place) = self.local.clone().try_acquire_owned() else {
            return;
        };
        let front = Arc::new(Front {
            gateway: self.gateway.clone(),
            address: self.door.address.clone(),
            inside: self.door.inside.clone(),
            use_: self.use_.clone(),
        });
        tokio::spawn(async move {
            let _place = place;
            let _ = stream.set_nodelay(true);
            let inside = front.inside.clone();
            let service = service_fn(move |request| {
                let front = front.clone();
                async move { Ok::<_, Infallible>(front.answer(request).await) }
            });
            let serving = hyper::server::conn::http1::Builder::new()
                .timer(TokioTimer::new())
                .serve_connection(TokioIo::new(stream), service)
                .with_upgrades();
            tokio::select! {
                () = inside.cancelled() => {}
                _ = serving => {}
            }
        });
    }
}

async fn open(options: &Options, with_invite: bool) -> Result<Connection, Failed> {
    // Keep one deadline across both attempts. If it fires, only an
    // unfinished relay dial rules out sending the invitation.
    let mut dialing = false;
    let opening = async {
        match open_once(options, with_invite, None, &mut dialing).await {
            Err(error) if app::no_place_left(&error) => {
                // Only now: it tells the relay that some app comes which the
                // machine knows.
                let ticket = match &options.invite {
                    Some((invite, _)) if with_invite => Some(invite.ticket()),
                    _ => options.tickets.take(&options.id).await,
                };
                match ticket {
                    Some(ticket) => {
                        open_once(options, with_invite, Some(&ticket), &mut dialing).await
                    }
                    None => Err(error),
                }
            }
            opened => opened,
        }
    };
    match tokio::time::timeout(OPEN_TIMEOUT, opening).await {
        Ok(opened) => opened.map_err(|error| {
            // The one with the relay is wrapped in [`Carried`].
            let source = error.get_ref();
            let inner = source.and_then(|it| it.downcast_ref());
            let wrong = matches!(inner, Some(rustls::Error::InvalidCertificate(_)));
            // A definite HTTP refusal prevents the sealed hello from
            // crossing. Other errors during WebSocket setup stay uncertain.
            let refused = matches!(
                source.and_then(|it| it.downcast_ref()),
                Some(WsError::Http(reply)) if reply.status() != StatusCode::SWITCHING_PROTOCOLS
            );
            let failure = if wrong {
                Failure::WrongKey
            } else {
                Failure::Unreachable
            };
            Failed {
                before_send: wrong || refused || source.is_some_and(|cause| cause.is::<Carried>()),
                ..Failed::new(failure, error)
            }
        }),
        Err(late) => Err(Failed {
            before_send: dialing,
            ..Failed::unreachable(late)
        }),
    }
}

/// What went wrong on the way to the relay, before anything sealed.
#[derive(Debug)]
struct Carried(io::Error);

impl std::fmt::Display for Carried {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "the relay cannot be reached: {}", self.0)
    }
}

impl std::error::Error for Carried {}

async fn open_once(
    options: &Options,
    with_invite: bool,
    ticket: Option<&str>,
    dialing: &mut bool,
) -> io::Result<Connection> {
    *dialing = true;
    let carrier = dial::dial(&options.hostname, options.tls.clone())
        .await
        .map_err(|error| io::Error::other(Carried(error)))?;
    *dialing = false;
    let invite = options.invite.as_ref().filter(|_| with_invite);
    let invite = invite.map(|(invite, name)| (invite, name.as_str()));
    let (host, machine) = (&options.hostname, options.machine);
    app::connect_websocket(carrier, host, machine, &options.key, invite, ticket).await
}

/// One local connection's view of the gateway.
struct Front {
    gateway: Gateway,
    address: Address,
    inside: CancellationToken,
    use_: watch::Sender<Use>,
}

/// Of one connection, and not of a request.
const HOP_BY_HOP: [HeaderName; 10] = [
    header::CONNECTION,
    header::HOST,
    HeaderName::from_static("http2-settings"),
    HeaderName::from_static("keep-alive"),
    HeaderName::from_static("proxy-connection"),
    header::PROXY_AUTHENTICATE,
    header::PROXY_AUTHORIZATION,
    header::TE,
    header::TRANSFER_ENCODING,
    header::UPGRADE,
];

fn end_to_end(headers: &HeaderMap) -> HeaderMap {
    let nominated: Vec<_> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|name| name.trim().parse::<HeaderName>().ok())
        .collect();
    let mut rest = headers.clone();
    for name in HOP_BY_HOP.iter().chain(&nominated) {
        rest.remove(name);
    }
    rest.remove(header::TRAILER);
    rest
}

fn nothing(status: StatusCode) -> Response<Body> {
    let body = Empty::new().map_err(|never: Infallible| match never {});
    let mut answer = Response::new(body.boxed());
    *answer.status_mut() = status;
    let no_store = HeaderValue::from_static("no-store");
    answer.headers_mut().insert(header::CACHE_CONTROL, no_store);
    answer
}

impl Front {
    async fn answer(&self, request: Request<Incoming>) -> Response<Body> {
        // A web page elsewhere can point a name of its own at this port, and
        // the browser then sends that name.
        let named = request.headers().get(header::HOST);
        let named = named.is_some_and(|host| host == self.address.authority().as_str());
        let Some(path) = self.address.inside(request.uri().path()) else {
            return nothing(StatusCode::NOT_FOUND);
        };
        if !named {
            return nothing(StatusCode::NOT_FOUND);
        }
        let query = request.uri().query();
        let query = query.map(|it| format!("?{it}")).unwrap_or_default();
        let uri = format!("http://{}{path}{query}", self.address.authority());
        let mut headers = end_to_end(request.headers());
        self.hide_secret(&mut headers);
        let socket = request
            .headers()
            .get(header::UPGRADE)
            .is_some_and(|it| it.as_bytes().eq_ignore_ascii_case(b"websocket"));
        let answered = if socket {
            self.websocket(request, &uri, headers).await
        } else {
            self.request(request, &uri, headers).await
        };
        answered.unwrap_or_else(|_| nothing(StatusCode::BAD_GATEWAY))
    }

    /// A web view says which page asked, with its whole address.
    fn hide_secret(&self, headers: &mut HeaderMap) {
        let Some(referer) = headers.get(header::REFERER) else {
            return;
        };
        let origin = format!("http://{}", self.address.authority());
        let inside = referer
            .to_str()
            .ok()
            .and_then(|it| it.strip_prefix(origin.as_str()))
            .and_then(|path| self.address.inside(path))
            .and_then(|path| format!("{origin}{path}").parse().ok());
        match inside {
            Some(inside) => headers.insert(header::REFERER, inside),
            None => headers.remove(header::REFERER),
        };
    }

    /// The answer's head as the app may read it.
    fn head(&self, headers: &HeaderMap) -> HeaderMap {
        let mut headers = end_to_end(headers);
        let origin = format!("http://{}", self.address.authority());
        let moved = headers
            .get(header::LOCATION)
            .and_then(|to| to.to_str().ok())
            .map(|to| to.strip_prefix(origin.as_str()).unwrap_or(to))
            .filter(|to| to.starts_with('/') && !to.starts_with("//"))
            .and_then(|to| self.address.outside(to).parse().ok());
        if let Some(to) = moved {
            headers.insert(header::LOCATION, to);
        }
        headers
    }

    async fn request(
        &self,
        request: Request<Incoming>,
        uri: &str,
        headers: HeaderMap,
    ) -> Result<Response<Body>, Failed> {
        let in_use = InUse::new(&self.use_);
        let (head, body) = request.into_parts();
        let mut asked = Request::new(body.map_err(io::Error::other).boxed());
        *asked.method_mut() = head.method;
        *asked.uri_mut() = uri.parse().map_err(Failed::unreachable)?;
        *asked.headers_mut() = headers;
        let mut opened = self.gateway.lane(Lane::Requests).await?;
        // Send without adding a round trip. Only readiness has a deadline,
        // never a request that the machine is already serving.
        let ready = opened.ready.clone();
        let sending = async {
            match opened.connection.send(asked).await {
                Ok(answer) => Ok(answer),
                Err(error) => {
                    self.gateway.check(Lane::Requests, &mut opened).await;
                    Err(Failed::unreachable(error))
                }
            }
        };
        let ((), answer) = tokio::try_join!(ready, sending)?;
        let (head, body) = answer.into_parts();
        let body = body.map_err(move |error| {
            let _held = &in_use;
            error
        });
        let mut answer = Response::new(body.boxed());
        *answer.status_mut() = head.status;
        *answer.headers_mut() = self.head(&head.headers);
        Ok(answer)
    }

    /// RFC 6455 from the app, RFC 8441 to the machine, and the same frames
    /// between them.
    async fn websocket(
        &self,
        mut request: Request<Incoming>,
        uri: &str,
        mut headers: HeaderMap,
    ) -> Result<Response<Body>, Failed> {
        let key = headers.remove(header::SEC_WEBSOCKET_KEY);
        let Some(key) = key.filter(|_| request.method() == Method::GET) else {
            return Ok(nothing(StatusCode::BAD_REQUEST));
        };
        let mut asked = app::websocket(uri).map_err(Failed::unreachable)?;
        asked.headers_mut().extend(headers);
        let mut opened = self.gateway.lane(Lane::Sockets).await?;
        opened.ready.clone().await?;
        let mut answer = match opened.connection.http.send_request(asked).await {
            Ok(answer) => answer,
            Err(error) => {
                self.gateway.check(Lane::Sockets, &mut opened).await;
                return Err(Failed::unreachable(error));
            }
        };
        let headers = self.head(answer.headers());
        if answer.status() != StatusCode::OK {
            let status = answer.status();
            let mut refused = Response::new(answer.into_body().map_err(io::Error::other).boxed());
            *refused.status_mut() = status;
            *refused.headers_mut() = headers;
            return Ok(refused);
        }
        let near = hyper::upgrade::on(&mut request);
        let far = hyper::upgrade::on(&mut answer);
        let inside = self.inside.clone();
        tokio::spawn(async move {
            tokio::select! {
                () = inside.cancelled() => {}
                _ = carry(near, far) => {}
            }
        });
        let mut accepted = nothing(StatusCode::SWITCHING_PROTOCOLS);
        *accepted.headers_mut() = headers;
        let accept = derive_accept_key(key.as_bytes());
        for (name, value) in [
            (header::CONNECTION, "Upgrade"),
            (header::UPGRADE, "websocket"),
            (header::SEC_WEBSOCKET_ACCEPT, accept.as_str()),
        ] {
            let value = value.parse().map_err(Failed::unreachable)?;
            accepted.headers_mut().insert(name, value);
        }
        Ok(accepted)
    }
}

async fn carry(near: OnUpgrade, far: OnUpgrade) -> io::Result<()> {
    let near = near.await.map_err(io::Error::other)?;
    let far = far.await.map_err(io::Error::other)?;
    let (mut near, mut far) = (TokioIo::new(near), TokioIo::new(far));
    tokio::io::copy_bidirectional(&mut near, &mut far).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use tokio::{io::duplex, time};
    use tunnel_connector::LoopbackOrigin;
    use tunnel_sealed::{Machine, Store};

    use super::*;

    #[tokio::test]
    async fn an_unanswered_lane_expires_once_for_all_waiters_and_cannot_be_reused() {
        let directory = tempfile::tempdir().unwrap();
        let store = Store::in_state(directory.path());
        let origin = LoopbackOrigin::new("127.0.0.1", 1).unwrap();
        let machine = Machine::open(store, origin, |_| {}).unwrap();
        let key = AppKey::generate().unwrap();
        let (near, far) = duplex(1 << 16);
        // Drive the peer only through connect, then leave the stream open
        // without a welcome or SETTINGS.
        let mut server = std::pin::pin!(machine.serve_tls(far, "localhost"));
        let connection = tokio::select! {
            biased;
            result = app::connect(near, machine.fingerprint(), &key, None, None) => result.unwrap(),
            ended = &mut server => panic!("peer ended during connect: {ended:?}"),
        };

        time::pause();
        for lane in [Lane::Requests, Lane::Sockets] {
            let stop = CancellationToken::new();
            let opened = Opened::new(1, connection.clone(), lane, stop.clone());
            let started = Instant::now();
            let later = async {
                time::sleep(OPEN_TIMEOUT / 2).await;
                opened.ready.clone().await
            };
            let wait = async { tokio::join!(opened.ready.clone(), later) };
            let (first, second) = time::timeout(OPEN_TIMEOUT + Duration::from_secs(1), wait)
                .await
                .expect("the second waiter restarted the deadline");
            assert!(started.elapsed() >= OPEN_TIMEOUT, "the lane gave up early");
            assert_eq!(first.unwrap_err().failure, Failure::Unreachable);
            assert_eq!(second.unwrap_err().failure, Failure::Unreachable);
            assert!(!connection.http.is_closed());
            assert!(opened.over());

            let closing = Opened::new(2, connection.clone(), lane, stop.clone());
            let wait = closing.ready.clone();
            let cancel = async {
                time::sleep(Duration::from_millis(1)).await;
                stop.cancel();
            };
            let (closed, ()) =
                time::timeout(Duration::from_secs(1), async { tokio::join!(wait, cancel) })
                    .await
                    .expect("shutdown left a readiness waiter");
            assert_eq!(closed.unwrap_err().failure, Failure::Unreachable);
            assert!(closing.over());
        }
    }
}
