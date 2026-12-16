//! The MASQUE listener accepts a single device association per mTLS
//! connection. The public WebSocket and MASQUE paths share relay admission.

use crate::{
    Error, HEADER_LIMIT, Role, SETUP, Socket, handshake, quic_config, socket::ServerStream,
    target::Association, tcp,
};
use bytes::Bytes;
use http::Response;
use quinn::{Endpoint, crypto::rustls::QuicServerConfig};
use std::{future::Future, net::SocketAddr, pin::Pin, sync::Arc, time::Duration};
use tokio::{task::JoinSet, time::timeout};
use tokio_util::sync::CancellationToken;
use tunnel_identity::TlsIdentity;

/// Invoked only after TLS and the fixed destination, method and profile have
/// been checked. The application makes its own capacity and readiness checks.
pub type Handler = Arc<dyn Fn(Incoming) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

enum Pending {
    H3(Box<ServerStream>),
    H2(tcp::Pending),
}

/// Authenticated request awaiting application admission. Deliberately does
/// not implement Debug. The attachment ticket is a bearer credential.
pub struct Incoming {
    role: Role,
    ticket: Option<String>,
    identity: TlsIdentity,
    addr: SocketAddr,
    target: Association,
    stream: Pending,
}

impl Incoming {
    pub(crate) fn h2(
        role: Role,
        ticket: Option<String>,
        identity: TlsIdentity,
        addr: SocketAddr,
        target: Association,
        pending: tcp::Pending,
    ) -> Self {
        Self {
            role,
            ticket,
            identity,
            addr,
            target,
            stream: Pending::H2(pending),
        }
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

    pub async fn reject(self, status: u16) -> Result<(), Error> {
        if !(400..600).contains(&status) {
            return Err(Error::Protocol);
        }
        let response = refusal(status)?;
        match self.stream {
            Pending::H2(stream) => stream.reject(response),
            Pending::H3(mut stream) => respond(&mut stream, response).await,
        }
    }

    pub async fn accept(self, max_message: usize) -> Result<Socket, Error> {
        self.role.check_limit(max_message)?;
        let response = Response::builder()
            .status(200)
            .header(crate::CAPSULE, "?1")
            .header(crate::PROFILE, self.role.protocol())
            .body(())
            .map_err(|_| Error::Protocol)?;
        match self.stream {
            Pending::H3(mut stream) => {
                timeout(SETUP, stream.send_response(response))
                    .await
                    .map_err(|_| Error::Transport)?
                    .map_err(|_| Error::Closed)?;
                Ok(Socket::server(
                    *stream,
                    self.role,
                    max_message,
                    self.addr,
                    self.target,
                ))
            }
            Pending::H2(stream) => Ok(Socket::h2_server(
                stream.accept(response)?,
                self.role,
                max_message,
                self.addr,
                self.target,
            )),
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
    limit: usize,
}

impl Server {
    pub fn bind(
        addr: SocketAddr,
        tls: Arc<rustls::ServerConfig>,
        limit: usize,
    ) -> Result<Self, Error> {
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
            .transport_config(quic_config())
            .max_incoming(limit)
            .migration(false);
        let endpoint = Endpoint::server(server, addr).map_err(|_| Error::Transport)?;
        let local = endpoint.local_addr().map_err(|_| Error::Transport)?;
        Ok(Self {
            endpoint,
            local,
            limit,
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
                    if tasks.len()>=self.limit {
                        incoming.refuse();
                        continue;
                    }
                    let handler=handler.clone();
                    let local=self.local;
                    let token=cancel.clone();
                    tasks.spawn(async move {
                        tokio::select!{
                            ()=token.cancelled()=>{},
                            _=connection(incoming,local,handler)=>{},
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
) -> Result<(), Error> {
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
        let target = Association::reserve().await?;
        respond(&mut offer, handshake::offer_response(target.port)).await?;
        drop(offer);
        let (request, mut stream) = next(&mut driver).await?;
        let params = if request.extensions().get::<h3::ext::Protocol>()
            == Some(&h3::ext::Protocol::CONNECT_UDP)
        {
            handshake::admit(&request, &authority, target.port)
        } else {
            Err(Error::Protocol)
        };
        let pending = match params {
            Ok((role, ticket)) => Some(Incoming {
                role,
                ticket,
                identity,
                addr: local,
                target,
                stream: Pending::H3(Box::new(stream)),
            }),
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
    let (quic, mut driver, pending) = timeout(SETUP, setup)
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
