//! A second kind of connection to the peers where it does better.
//!
//! On a short link that loses nothing, HTTP/2 needs less work than HTTP/3. On
//! any other, one lost packet holds up everything on its connection. So the
//! client's own connections stay as they are, and where [`PeerClient::go_nearby`]
//! says so there is another one beside them, for calls alone. What can last for
//! days never goes there, and neither does a call that would have to wait for
//! the connection.

use std::{collections::HashSet, net::SocketAddr, sync::Arc};

use tokio::{sync::Semaphore, sync::watch, time::Instant};

use super::{
    Checkout, PeerCarrier, PeerClient, PeerConnectionHandle, PeerDestination, PeerPoolShared,
    PeerTransportError, choice::Dialer, tcp::TcpDialer,
};

pub(super) struct Nearby {
    pub(super) client: PeerClient,
    /// The peers whose calls go over `client`.
    peers: watch::Sender<HashSet<Peer>>,
}

type Peer = (SocketAddr, String);

fn peer(destination: &PeerDestination) -> Peer {
    (destination.address, destination.server_name.clone())
}

impl PeerClient {
    /// Be able to make connections over `carrier` beside this client's own
    /// ([`Self::go_nearby`]). Call this last: they get what the client has now.
    ///
    /// They count against a limit of their own, as large as the client's.
    ///
    /// # Errors
    /// `carrier` does not run over TCP, or the configuration cannot serve it.
    pub fn with_nearby(
        mut self,
        carrier: PeerCarrier,
        tls: rustls::ClientConfig,
    ) -> Result<Self, PeerTransportError> {
        let source = self.endpoint.local_addr().ok().map(|local| local.ip());
        let client = Self {
            dialers: Arc::new([Dialer::Tcp(TcpDialer::new(carrier, source, tls, true)?)]),
            connections: Arc::new(Semaphore::new(self.limits.max_connections)),
            state: PeerPoolShared::new(),
            cancel: self.cancel.child_token(),
            nearby: None,
            ..self.clone()
        };
        self.nearby = Some(Arc::new(Nearby {
            client,
            peers: watch::Sender::default(),
        }));
        Ok(self)
    }

    /// Whether a separate pool for short calls was explicitly enabled.
    #[must_use]
    pub fn has_nearby(&self) -> bool {
        self.nearby.is_some()
    }

    /// Open a connection to `destination` beside the client's own, and send the
    /// calls that begin from now on over it.
    ///
    /// # Errors
    /// The peer cannot be reached that way. Its calls stay where they are.
    pub async fn go_nearby(&self, destination: &PeerDestination) -> Result<(), PeerTransportError> {
        let nearby = self
            .nearby
            .as_ref()
            .ok_or(PeerTransportError::InvalidLimits)?;
        nearby.client.connect(destination.clone()).await?;
        nearby
            .peers
            .send_if_modified(|peers| peers.insert(peer(destination)));
        Ok(())
    }

    /// Send the calls that begin from now on over the client's own connections
    /// again. Those under way end where they are, and then that connection
    /// closes, as any that nobody uses.
    pub fn leave_nearby(&self, destination: &PeerDestination) {
        if let Some(nearby) = &self.nearby {
            nearby
                .peers
                .send_if_modified(|peers| peers.remove(&peer(destination)));
        }
    }

    /// [`Self::connect_for_request`] for a call that ends by itself, which may
    /// go over a connection of [`Self::go_nearby`] if that is open.
    ///
    /// # Errors
    /// As [`Self::connect_for_request`].
    pub async fn connect_for_call(
        &self,
        destination: PeerDestination,
    ) -> Result<PeerConnectionHandle, PeerTransportError> {
        if let Some(nearby) = &self.nearby
            && nearby.peers.borrow().contains(&peer(&destination))
            && let Some(connection) = nearby.client.open_connection(destination.clone()).await
        {
            return Ok(connection);
        }
        self.connect_for_request(destination).await
    }

    /// A connection that is there already. If there is none, one is made for
    /// the calls that come later.
    async fn open_connection(&self, destination: PeerDestination) -> Option<PeerConnectionHandle> {
        let deadline = Instant::now() + self.limits.handshake_timeout;
        let checkout = self.check_out(destination, self.limits.spread, false, deadline);
        match checkout.await.ok()? {
            Checkout::Reuse { handle, .. } => Some(handle),
            Checkout::Dial(to_dial) => {
                let client = self.clone();
                tokio::spawn(async move {
                    if let Err(error) = client.take_turn(to_dial, deadline).await {
                        tracing::debug!(%error, "no connection beside the relay peer's first");
                    }
                });
                None
            }
        }
    }
}
