//! The MASQUE listener accepts a single device association per mTLS
//! connection. The public WebSocket and MASQUE paths share relay admission.

use crate::{
    Error, HEADER_LIMIT, QuicProfile, Role, SETUP, Socket, WindowProfile, WindowSettings,
    apply_quic_window, handshake, quic_config, socket::ServerStream, target::offer_port, tcp, udp,
};
use bytes::Bytes;
use http::Response;
use quinn::{Endpoint, crypto::rustls::QuicServerConfig};
use std::{future::Future, net::SocketAddr, pin::Pin, sync::Arc, time::Duration};
use tokio::{
    sync::{Semaphore, watch},
    task::JoinSet,
    time::timeout,
};
use tokio_util::sync::CancellationToken;
use tunnel_identity::TlsIdentity;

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

/// HTTP/3 device listener. Its credentials and UDP socket are completely
/// separate from the private peer listener.
pub struct Server {
    endpoint: Endpoint,
    local: SocketAddr,
    places: Arc<Semaphore>,
    profile: WindowProfile,
}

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
        let quic = profile.into();
        if !(1..=4096).contains(&limit) {
            return Err(Error::Limit);
        }
        let mut tls = (*tls).clone();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        tls.max_early_data_size = 0;
        tls.send_tls13_tickets = 0;
        let config = QuicServerConfig::try_from(tls).map_err(|_| Error::Protocol)?;
        let mut server = quinn::ServerConfig::with_crypto(Arc::new(config));
        server
            .transport_config(quic_config(quic))
            .max_incoming(limit)
            .migration(false);
        let endpoint = udp::server(server, addr).map_err(|_| Error::Transport)?;
        let local = endpoint.local_addr().map_err(|_| Error::Transport)?;
        Ok(Self {
            endpoint,
            local,
            places: Arc::new(Semaphore::new(limit)),
            profile: quic.windows,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    /// Stop admitting new sockets independently of dropping live carriers.
    /// A per-connection protocol or TLS failure ends only that connection.
    pub async fn serve(
        self,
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
                    let Ok(place)=self.places.clone().try_acquire_owned() else {
                        incoming.refuse();
                        continue;
                    };
                    let handler=handler.clone();
                    let local=self.local;
                    let token=cancel.clone();
                    tasks.spawn(async move {
                        tokio::select!{
                            ()=token.cancelled()=>{},
                            _=connection(incoming,local,handler,profile,Box::new(place))=>{},
                        }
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

type Driver = h3::server::Connection<h3_quinn::Connection, Bytes>;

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

async fn connection(
    incoming: quinn::Incoming,
    local: SocketAddr,
    handler: Handler,
    server_profile: WindowProfile,
    place: Place,
) -> Result<(), Error> {
    let occupied = Occupied::new(place);
    let setup = async {
        let quic = incoming.await.map_err(|_| Error::Transport)?;
        let chain = quic
            .peer_identity()
            .ok_or(Error::Protocol)?
            .downcast::<Vec<rustls::pki_types::CertificateDer<'static>>>()
            .map_err(|_| Error::Protocol)?;
        let identity = tunnel_identity::parse_leaf_identity(&chain).map_err(|_| Error::Protocol)?;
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
            Ok((role, ticket)) => Some(Incoming::new(
                role,
                ticket,
                identity,
                local,
                Pending::H3 {
                    stream: Box::new(stream),
                    connection: quic.clone(),
                },
                server_profile.is_large() && handshake::large_flow_requested(request.headers()),
                occupied.clone(),
            )),
            Err(error) => {
                let status = match error {
                    Error::Refused { status, .. } => status,
                    _ => 400,
                };
                respond(&mut stream, refusal(status)?).await?;
                None
            }
        };
        Ok::<_, Error>((quic, driver, pending))
    };
    let (quic, mut driver, pending) = timeout(SETUP, Box::pin(setup))
        .await
        .map_err(|_| Error::Transport)??;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::udp::tests::{Breaking, End, breaking};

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
            places: Arc::new(Semaphore::new(8)),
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
