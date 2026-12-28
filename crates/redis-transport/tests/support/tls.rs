//! Exercise the public TLS endpoint over a live-child checked TCP stream.
use super::{disposable::Redis, owned::OwnedEndpoint};
use redis_transport::{Dial, Endpoint, Error, Login, Stream};
use std::{net::TcpListener, sync::Arc, time::Duration};
use tokio::time::Instant;
use tokio_rustls::rustls::ClientConfig;

// Endpoint::dial starts TLS as soon as TCP connects. Let it talk to our
// own listener only after *raw* passed both live-child checks. Forward
// this one handshake and session over that exact socket, never redial.
pub(super) struct TlsDial<D = Endpoint> {
    raw: OwnedEndpoint<D>,
    listener: tokio::net::TcpListener,
    endpoint: Endpoint,
}

impl<D: Dial> Dial for TlsDial<D> {
    type Stream = Stream;

    async fn dial(&self, deadline: Instant) -> Result<Stream, Error> {
        let mut child = self.raw.dial(deadline).await?;
        let mut handshake = std::pin::pin!(self.endpoint.dial(deadline));
        let (mut client, _) = tokio::select! {
            result = &mut handshake => return result,
            accepted = self.listener.accept() => accepted.expect("TLS fixture listener"),
        };
        let relay = tokio::spawn(async move {
            // Allow the certificate and ACL checks after the handshake. Bound
            // the copy even if the dial or either peer goes away midstream.
            let forward = tokio::io::copy_bidirectional(&mut client, &mut child);
            tokio::time::timeout_at(deadline + Duration::from_secs(5), forward).await
        });
        let result = handshake.await;
        if result.is_err() {
            relay.abort();
        }
        result
    }
}

impl Redis {
    pub(super) fn tls_over<D: Dial>(
        &self,
        raw: D,
        tls: Arc<ClientConfig>,
        database: u32,
    ) -> (TlsDial<D>, Login) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("rediss://{}/{database}", listener.local_addr().unwrap());
        let (endpoint, login) = Endpoint::from_url(&url, Some(tls)).unwrap();
        let dial = TlsDial {
            raw: OwnedEndpoint {
                owner: self.owner.clone(),
                endpoint: raw,
            },
            listener: tokio::net::TcpListener::from_std(listener).unwrap(),
            endpoint,
        };
        (dial, login)
    }
}
