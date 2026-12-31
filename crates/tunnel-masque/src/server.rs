//! The MASQUE listener accepts a single device association per mTLS
//! connection. The public WebSocket and MASQUE paths share relay admission.

use crate::{Error, Role, Socket, WindowProfile, WindowSettings, tcp};
#[cfg(feature = "http3")]
use crate::{
    HEADER_LIMIT, QuicProfile, RestartSecret, SETUP, apply_quic_window, handshake, quic_config,
    socket::ServerStream, target::offer_port, tls::ServerTls, udp,
};
#[cfg(feature = "http3")]
use bytes::Bytes;
use http::Response;
#[cfg(feature = "http3")]
use quinn::Endpoint;
#[cfg(feature = "http3")]
use std::{collections::HashMap, net::IpAddr, time::Duration};
use std::{future::Future, net::SocketAddr, pin::Pin, sync::Arc};
use tokio::sync::watch;
#[cfg(feature = "http3")]
use tokio::{sync::Semaphore, task::JoinSet, time::timeout};
#[cfg(feature = "http3")]
use tokio_util::sync::CancellationToken;
use tunnel_identity::TlsIdentity;
#[cfg(feature = "http3")]
use tunnel_rush::{Expected, HANDSHAKES};

/// Invoked only after TLS and the fixed destination, method and profile have
/// been checked. The application makes its own capacity and readiness checks.
pub type Handler = Arc<dyn Fn(Incoming) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

/// What an association occupies in its listener until it is admitted.
///
/// The listener bounds connections that are still being set up.  Once the
/// application has admitted one to its own bounded pool, [`Incoming`] gives
/// the place back, so connected devices do not use up the listener.
pub type Place = Box<dyn Send + Sync>;

/// What one connection occupies now: its listener place, or after admission
/// what the application gave to [`Incoming::hold`].  The connection owns it
/// until it is closed, so one that lingers after its handler still counts.
#[derive(Clone)]
pub(crate) struct Occupied(Arc<watch::Sender<Option<Place>>>);

impl Occupied {
    pub(crate) fn new(place: Place) -> Self {
        Self(Arc::new(watch::Sender::new(Some(place))))
    }

    fn admitted(&self, instead: Option<Place>) {
        drop(self.0.send_replace(instead));
    }
}

pub(crate) enum Pending {
    #[cfg(feature = "http3")]
    H3 {
        stream: Box<ServerStream>,
        connection: quinn::Connection,
    },
    H2 {
        stream: tcp::Pending,
        upgrade: tcp::H2WindowSender,
    },
}

/// Authenticated request awaiting application admission. Deliberately does
/// not implement Debug. The attachment ticket is a bearer credential.
pub struct Incoming {
    role: Role,
    ticket: Option<String>,
    identity: TlsIdentity,
    addr: SocketAddr,
    stream: Pending,
    large_windows: bool,
    occupied: Occupied,
    instead: Option<Place>,
}

impl Incoming {
    pub(crate) fn new(
        role: Role,
        ticket: Option<String>,
        identity: TlsIdentity,
        addr: SocketAddr,
        stream: Pending,
        large_windows: bool,
        occupied: Occupied,
    ) -> Self {
        Self {
            role,
            ticket,
            identity,
            addr,
            stream,
            large_windows,
            occupied,
            instead: None,
        }
    }

    /// What the connection occupies from its acceptance until it is closed,
    /// in place of the listener's place.  A refused one keeps that place.
    #[must_use]
    pub fn hold(mut self, instead: Place) -> Self {
        self.instead = Some(instead);
        self
    }

    pub fn role(&self) -> Role {
        self.role
    }
    pub fn ticket(&self) -> Option<&str> {
        self.ticket.as_deref()
    }
    pub fn identity(&self) -> &TlsIdentity {
        &self.identity
    }

    /// Whether the authenticated CONNECT requested the exact large-flow
    /// capability and this endpoint supports negotiating it.
    pub fn requests_large_windows(&self) -> bool {
        self.large_windows
    }

    pub async fn reject(self, status: u16) -> Result<(), Error> {
        if !(400..600).contains(&status) {
            return Err(Error::Protocol);
        }
        let response = refusal(status)?;
        match self.stream {
            Pending::H2 { stream, .. } => stream.reject(response),
            #[cfg(feature = "http3")]
            Pending::H3 { mut stream, .. } => respond(&mut stream, response).await,
        }
    }

    pub async fn accept(self, max_message: usize) -> Result<Socket, Error> {
        self.accept_with_profile(max_message, WindowProfile::Standard)
            .await
    }

    /// Accept the CONNECT with an explicit flow-control profile.
    ///
    /// `Large` is downgraded to the standard profile unless the peer's exact
    /// large-flow request was recorded on this authenticated CONNECT.
    pub async fn accept_with_profile(
        self,
        max_message: usize,
        profile: WindowProfile,
    ) -> Result<Socket, Error> {
        self.role.check_limit(max_message)?;
        let Incoming {
            role,
            addr,
            stream,
            large_windows,
            occupied,
            instead,
            ..
        } = self;
        let large = profile.is_large() && large_windows;
        let response = Response::builder()
            .status(200)
            .header(crate::CAPSULE, "?1")
            .header(crate::PROFILE, role.protocol());
        let response = if large {
            response.header(crate::FLOW_HEADER, crate::FLOW_LARGE)
        } else {
            response
        }
        .body(())
        .map_err(|_| Error::Protocol)?;
        match stream {
            #[cfg(feature = "http3")]
            Pending::H3 {
                mut stream,
                connection,
            } => {
                if large {
                    apply_quic_window(&connection, profile, role);
                }
                timeout(SETUP, stream.send_response(response))
                    .await
                    .map_err(|_| Error::Transport)?
                    .map_err(|_| Error::Closed)?;
                let mut socket = Socket::server(*stream, role, max_message, addr);
                if large {
                    socket.set_window_profile(profile);
                }
                occupied.admitted(instead);
                Ok(socket)
            }
            Pending::H2 { stream, upgrade } => {
                if large {
                    tcp::request_h2_window_upgrade(
                        &upgrade,
                        WindowSettings::for_profile(profile, role),
                    )
                    .await?;
                }
                let mut socket =
                    Socket::h2_server(stream.accept(response)?, role, max_message, addr);
                if large {
                    socket.set_window_profile(profile);
                }
                occupied.admitted(instead);
                Ok(socket)
            }
        }
    }
}

fn refusal(status: u16) -> Result<Response<()>, Error> {
    let mut builder = Response::builder().status(status);
    if matches!(status, 429 | 503) {
        builder = builder.header(http::header::RETRY_AFTER, "1");
    }
    builder.body(()).map_err(|_| Error::Protocol)
}

#[cfg(feature = "http3")]
async fn respond(stream: &mut ServerStream, response: Response<()>) -> Result<(), Error> {
    timeout(SETUP, async {
        stream
            .send_response(response)
            .await
            .map_err(|_| Error::Closed)?;
        stream.finish().await.map_err(|_| Error::Closed)
    })
    .await
    .map_err(|_| Error::Transport)?
}

/// The places for connections that are being set up.
#[cfg(feature = "http3")]
struct Room {
    all: Arc<Semaphore>,
    /// Those that anyone can have. The rest is for the second connection of a
    /// device that has just made its first, which would otherwise lose the
    /// session.
    first: Arc<Semaphore>,
    limit: usize,
    /// Those with a connection here. An IPv6 sender has a whole /64.
    senders: HashMap<IpAddr, Arc<Semaphore>>,
    expected: Expected,
}

#[cfg(feature = "http3")]
impl Room {
    fn new(limit: usize) -> Self {
        Self {
            all: Arc::new(Semaphore::new(limit)),
            first: Arc::new(Semaphore::new(limit - limit / 4)),
            limit,
            senders: HashMap::new(),
            expected: Expected::default(),
        }
    }

    /// Whether a sender has to show first that it gets what is sent to its
    /// address. One packet in anyone's name takes a place for as long as
    /// a setup may last, and the way there and back costs a real device
    /// little. So it is only asked for once a quarter of the places are taken.
    fn is_busy(&self) -> bool {
        self.all.available_permits() < self.limit - self.limit / 4
    }

    /// One of the places that are kept, or any other.
    fn take_expected(&self) -> Option<Place> {
        let place = self.all.clone().try_acquire_owned().ok()?;
        Some(Box::new(place))
    }

    /// A place for one that is not expected. One sender leaves an
    /// eighth to others: a fleet behind one address needs many at once, and a
    /// stranger with one address must not have them all.
    fn take(&mut self, sender: IpAddr) -> Option<Place> {
        let sender = match sender.to_canonical() {
            IpAddr::V6(address) => IpAddr::V6((u128::from(address) >> 64 << 64).into()),
            address @ IpAddr::V4(_) => address,
        };
        if self.senders.len() > 2 * self.limit {
            // Each place holds its sender too, so at most `limit` stay.
            self.senders
                .retain(|_, places| Arc::strong_count(places) > 1);
        }
        let most = self.limit - self.limit / 4 - self.limit / 8;
        let own = self
            .senders
            .entry(sender)
            .or_insert_with(|| Arc::new(Semaphore::new(most)))
            .clone()
            .try_acquire_owned()
            .ok()?;
        let first = self.first.clone().try_acquire_owned().ok()?;
        let place = self.all.clone().try_acquire_owned().ok()?;
        Some(Box::new((place, first, own)))
    }
}

/// HTTP/3 device listener. Its credentials and UDP socket are completely
/// separate from the private peer listener.
#[cfg(feature = "http3")]
pub struct Server {
    endpoint: Endpoint,
    local: SocketAddr,
    room: Room,
    profile: WindowProfile,
}

#[cfg(feature = "http3")]
impl Server {
    pub fn bind(
        addr: SocketAddr,
        tls: Arc<rustls::ServerConfig>,
        limit: usize,
    ) -> Result<Self, Error> {
        Self::bind_with_profile(addr, tls, limit, WindowProfile::Standard)
    }

    /// Bind an HTTP/3 MASQUE listener with an explicit QUIC stream profile.
    ///
    /// `limit` bounds the connections that no handler has accepted yet. The
    /// handler bounds the rest: it must hold a permit of its own for as long
    /// as it uses the [`Socket`].
    ///
    /// Connection-level credit remains at the standard value until an
    /// authenticated CONNECT is accepted with the large profile.
    pub fn bind_with_profile(
        addr: SocketAddr,
        tls: Arc<rustls::ServerConfig>,
        limit: usize,
        profile: impl Into<QuicProfile>,
    ) -> Result<Self, Error> {
        Self::bind_after_restart(addr, tls, limit, profile, None)
    }

    /// [`Self::bind_with_profile`], and devices whose connections ended with
    /// an earlier process that had the same secret are told so.
    pub fn bind_after_restart(
        addr: SocketAddr,
        tls: Arc<rustls::ServerConfig>,
        limit: usize,
        profile: impl Into<QuicProfile>,
        restart: Option<&RestartSecret>,
    ) -> Result<Self, Error> {
        let quic = profile.into();
        if !(1..=4096).contains(&limit) {
            return Err(Error::Limit);
        }
        let mut tls = (*tls).clone();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let config = ServerTls::new(tls).ok_or(Error::Protocol)?;
        let mut server = quinn::ServerConfig::with_crypto(Arc::new(config));
        server
            .transport_config(quic_config(quic))
            .max_incoming(limit)
            .migration(quic.follow_network);
        let endpoint = udp::server(server, addr, restart).map_err(|_| Error::Transport)?;
        let local = endpoint.local_addr().map_err(|_| Error::Transport)?;
        Ok(Self {
            endpoint,
            local,
            room: Room::new(limit),
            profile: quic.windows,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    /// Stop admitting new sockets independently of dropping live carriers.
    /// A per-connection protocol or TLS failure ends only that connection.
    pub async fn serve(
        mut self,
        handler: Handler,
        stop: CancellationToken,
        cancel: CancellationToken,
    ) -> Result<(), Error> {
        let mut tasks = JoinSet::new();
        let mut accepting = true;
        let profile = self.profile;
        loop {
            tokio::select! {
                biased;
                ()=cancel.cancelled()=>break,
                ()=stop.cancelled(),if accepting=>{
                    self.endpoint.set_server_config(None);
                    accepting=false;
                },
                Some(result)=tasks.join_next(),if !tasks.is_empty()=>{
                    result.map_err(|_|Error::Transport)?;
                },
                incoming=self.endpoint.accept(),if accepting=>{
                    let incoming=incoming.ok_or(Error::Closed)?;
                    let sender=incoming.remote_address().ip();
                    if !incoming.remote_address_validated()&&self.room.is_busy() {
                        // Cannot fail for one that is not validated.
                        let _=incoming.retry();
                        continue;
                    }
                    let expected=self.room.expected.is_expected(sender);
                    let place=if expected {
                        HANDSHAKES.started();
                        self.room.take_expected()
                    } else {
                        self.room.take(sender)
                    };
                    let Some(place)=place else {
                        incoming.refuse();
                        continue;
                    };
                    let occupied=Occupied::new(place);
                    let second=self.room.expected.clone();
                    let came=(!expected).then(tokio::time::Instant::now);
                    // On the heap and freed when it ends: the task lives as
                    // long as the device stays.
                    let setup=Box::pin(set_up(
                        incoming,came,second,self.local,profile,occupied.clone(),
                    ));
                    let handler=handler.clone();
                    let token=cancel.clone();
                    tasks.spawn(async move {
                        tokio::select!{
                            ()=token.cancelled()=>{},
                            _=connection(setup,handler)=>{},
                        }
                        drop(occupied);
                    });
                }
            }
        }
        self.endpoint.close(0u32.into(), b"shutdown");
        while let Some(result) = tasks.join_next().await {
            result.map_err(|_| Error::Transport)?;
        }
        Ok(())
    }
}

#[cfg(feature = "http3")]
type Driver = h3::server::Connection<h3_quinn::Connection, Bytes>;

#[cfg(feature = "http3")]
async fn next(driver: &mut Driver) -> Result<(http::Request<()>, ServerStream), Error> {
    driver
        .accept()
        .await
        .map_err(|_| Error::Closed)?
        .ok_or(Error::Closed)?
        .resolve_request()
        .await
        .map_err(|_| Error::Protocol)
}

/// A connection whose device has asked for its association, or has been
/// refused one.
#[cfg(feature = "http3")]
type Ready = (quinn::Connection, Driver, Option<Incoming>);

#[cfg(feature = "http3")]
async fn set_up(
    incoming: quinn::Incoming,
    // `None` for one that need not wait for its turn.
    came: Option<tokio::time::Instant>,
    second: Expected,
    local: SocketAddr,
    server_profile: WindowProfile,
    occupied: Occupied,
) -> Result<Ready, Error> {
    // A device takes two seconds of silence for a relay that is not there. One
    // that is told that there is no place asks again.
    if let Some(came) = came
        && !HANDSHAKES.may_start(came, Duration::from_secs(1)).await
    {
        incoming.refuse();
        return Err(Error::Closed);
    }
    timeout(
        SETUP,
        associate(incoming, second, local, server_profile, occupied),
    )
    .await
    .map_err(|_| Error::Transport)?
}

#[cfg(feature = "http3")]
async fn associate(
    incoming: quinn::Incoming,
    second: Expected,
    local: SocketAddr,
    server_profile: WindowProfile,
    occupied: Occupied,
) -> Result<Ready, Error> {
    let quic = incoming.await.map_err(|_| Error::Transport)?;
    let identity = quic
        .peer_identity()
        .and_then(|identity| identity.downcast::<TlsIdentity>().ok())
        .map(|identity| *identity)
        .ok_or(Error::Protocol)?;
    if !identity.role().is_device() {
        return Err(Error::Protocol);
    }
    let mut driver = h3::server::builder()
        .enable_extended_connect(true)
        .enable_datagram(false)
        .send_grease(false)
        .max_field_section_size(HEADER_LIMIT)
        .build::<_, Bytes>(h3_quinn::Connection::new(quic.clone()))
        .await
        .map_err(|_| Error::Transport)?;
    let (get, mut offer) = next(&mut driver).await?;
    let authority = handshake::offer_authority(&get)?;
    if offer
        .recv_data()
        .await
        .map_err(|_| Error::Protocol)?
        .is_some()
    {
        return Err(Error::Protocol);
    }
    let port = offer_port();
    respond(&mut offer, handshake::offer_response(port)).await?;
    drop(offer);
    let (request, mut stream) = next(&mut driver).await?;
    let params = if request.extensions().get::<h3::ext::Protocol>()
        == Some(&h3::ext::Protocol::CONNECT_UDP)
    {
        handshake::admit(&request, &authority, port)
    } else {
        Err(Error::Protocol)
    };
    let pending = match params {
        Ok((role, ticket)) => {
            if role == Role::Control {
                second.expect(quic.remote_address().ip());
            }
            Some(Incoming::new(
                role,
                ticket,
                identity,
                local,
                Pending::H3 {
                    stream: Box::new(stream),
                    connection: quic.clone(),
                },
                server_profile.is_large() && handshake::large_flow_requested(request.headers()),
                occupied,
            ))
        }
        Err(error) => {
            let status = match error {
                Error::Refused { status, .. } => status,
                _ => 400,
            };
            respond(&mut stream, refusal(status)?).await?;
            None
        }
    };
    Ok((quic, driver, pending))
}

#[cfg(feature = "http3")]
async fn connection(
    setup: Pin<Box<impl Future<Output = Result<Ready, Error>>>>,
    handler: Handler,
) -> Result<(), Error> {
    let (quic, mut driver, pending) = setup.await?;
    if let Some(request) = pending {
        tokio::select! {
            ()=handler(request)=>{},
            // A connection represents only one socket. A third request must
            // never be able to race another admission under this identity.
            _=driver.accept()=>return Err(Error::Protocol),
            _=quic.closed()=>return Ok(()),
        }
    }
    // Give the client a chance to observe the final response or close. An
    // immediate QUIC CONNECTION_CLOSE can overtake a queued STREAM frame.
    let _ = timeout(Duration::from_secs(1), quic.closed()).await;
    Ok(())
}

#[cfg(all(test, feature = "http3"))]
mod tests {
    use super::*;
    use crate::udp::tests::{Breaking, End, breaking};

    #[test]
    #[ignore = "manual QUIC layout report"]
    fn idle_quic_layout() {
        use crate::tests::{layout, output_layout};

        println!(
            "tunnel-masque {}-{} debug_assertions={} compact={}",
            std::env::consts::ARCH,
            std::env::consts::OS,
            cfg!(debug_assertions),
            cfg!(feature = "compact-quic-events"),
        );
        layout::<quinn_proto::Connection>();
        layout::<quinn_proto::ConnectionEvent>();
        layout::<quinn::Connection>();
        layout::<h3_quinn::Connection>();
        layout::<h3::quic::StreamId>();
        layout::<h3::SharedState>();
        layout::<h3::connection::ConnectionInner<h3_quinn::Connection, Bytes>>();
        layout::<Driver>();
        // The inner connection future, excluding the outer cancellation task.
        output_layout(
            |(incoming, came, second, local, profile, occupied, handler)| {
                let setup = Box::pin(set_up(incoming, came, second, local, profile, occupied));
                connection(setup, handler)
            },
        );
    }

    #[test]
    fn one_sender_leaves_places_to_others() {
        let mut room = Room::new(8);
        let sender = |last: u16| IpAddr::from([0x2001, 0xdb8, 0, last, 0, 0, 0, last]);
        let mut fill = |sender| std::iter::from_fn(|| room.take(sender)).collect::<Vec<_>>();
        let first = fill(sender(1));
        assert_eq!(first.len(), 5);
        // The same /64 is the same sender.
        assert_eq!(fill("2001:db8:0:1::7".parse().unwrap()).len(), 0);
        let second = fill(sender(2));
        assert_eq!((second.len(), fill(sender(3)).len()), (1, 0));
        // Second connections have the rest.
        let expected: Vec<_> = std::iter::from_fn(|| room.take_expected()).collect();
        assert_eq!(expected.len(), 2);
        drop((first, expected));
        assert!(!room.is_busy(), "one is taken");
        let more = (room.take(sender(3)), room.take_expected());
        assert!(room.is_busy());
        drop((second, more));
        for n in 10..100 {
            assert!(room.take(sender(n)).is_some());
        }
        assert!(room.senders.len() <= 17, "{}", room.senders.len());
    }

    const LONG: Duration = Duration::from_secs(10);

    /// A listener that serves, with a connection on it.
    async fn serving() -> (
        tokio::task::JoinHandle<Result<(), Error>>,
        Arc<Breaking>,
        quinn::Connection,
    ) {
        let (endpoint, socket, config) = breaking();
        let server = Server {
            local: endpoint.local_addr().unwrap(),
            endpoint,
            room: Room::new(8),
            profile: QuicProfile::from(WindowProfile::Standard).windows,
        };
        let address = server.local_addr();
        let handler: Handler = Arc::new(|_| Box::pin(async {}));
        let (stop, cancel) = (CancellationToken::new(), CancellationToken::new());
        let serving = tokio::spawn(server.serve(handler, stop, cancel));
        let dialler = udp::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let dialled = dialler
            .connect_with(config, address, "localhost")
            .unwrap()
            .await
            .unwrap();
        (serving, socket, dialled)
    }

    /// A relay whose HTTP/3 has gone quiet must not go on saying that it is
    /// ready: a listener that returns while nobody stopped it ends the relay.
    #[tokio::test]
    async fn the_listener_ends_when_its_socket_fails() {
        let (serving, socket, _dialled) = serving().await;
        assert!(!serving.is_finished());
        socket.end(End::Error);
        let ended = timeout(LONG, serving).await.expect("it ends").unwrap();
        assert!(matches!(ended, Err(Error::Closed)), "{ended:?}");
    }

    /// The reader's thread dies of a panic. That takes the process with it, so
    /// the relay runs in a process of its own here.
    #[cfg(unix)]
    #[test]
    fn a_panic_of_the_reader_ends_the_process() {
        use std::os::unix::process::ExitStatusExt;

        const INSIDE: &str = "TUNNEL_MASQUE_TEST_READER_PANIC";
        if std::env::var_os(INSIDE).is_some() {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                let (_serving, socket, _dialled) = serving().await;
                socket.end(End::Panic);
                tokio::time::sleep(LONG).await;
            });
            // Quiet for all that time: the parent sees an ordinary end.
            std::process::exit(0);
        }
        let name = "server::tests::a_panic_of_the_reader_ends_the_process";
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--nocapture"])
            .env(INSIDE, "1")
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&output.stderr);
        assert!(said.contains("the reader dies"), "{said}");
        assert_eq!(output.status.signal(), Some(6), "{}: {said}", output.status);
    }
}
