//! Exercise the public TLS endpoint over a live-child checked TCP stream.
use super::{disposable::Redis, owned::OwnedEndpoint};
use redis_transport::{Dial, Endpoint, Error, Login, Stream};
use std::{net::Ipv4Addr, sync::Arc, time::Duration};
use tokio::{net::TcpListener, task::JoinSet, time::Instant};
use tokio_rustls::rustls::ClientConfig;

// Endpoint::dial starts TLS as soon as TCP connects. Let it talk to our
// own listener only after *raw* passed both live-child checks. Forward
// this one handshake and session over that exact socket, never redial.
pub(super) type TlsDial<D = Endpoint> = Bridge<OwnedEndpoint<D>>;

pub(super) struct Bridge<D> {
    pub(super) raw: D,
    pub(super) tls: Arc<ClientConfig>,
}

impl<D: Dial> Dial for Bridge<D> {
    type Stream = Stream;

    async fn dial(&self, deadline: Instant) -> Result<Stream, Error> {
        let mut child = self.raw.dial(deadline).await?;
        // A cancelled connect can already be in the accept queue. The
        // queue must die with this future, even if the factory is reused.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let endpoint = Endpoint::new(
            "127.0.0.1",
            listener.local_addr().unwrap().port(),
            Some(self.tls.clone()),
        )?;
        let mut handshake = std::pin::pin!(endpoint.dial(deadline));
        let (mut client, _) = tokio::select! {
            biased;
            accepted = listener.accept() => accepted.expect("TLS fixture listener"),
            result = &mut handshake => return result,
        };
        drop(listener);
        // Dropping the dial between accept and handshake aborts the
        // forwarder, including when the raw peer holds its half open.
        let mut relay = JoinSet::new();
        relay.spawn(async move {
            // Allow the certificate and ACL checks after the handshake. Bound
            // the copy even if the dial or either peer goes away midstream.
            let forward = tokio::io::copy_bidirectional(&mut client, &mut child);
            tokio::time::timeout_at(deadline + Duration::from_secs(5), forward).await
        });
        let stream = handshake.await?;
        relay.detach_all();
        Ok(stream)
    }
}

impl Redis {
    pub(super) fn tls_over<D: Dial>(
        &self,
        raw: D,
        tls: Arc<ClientConfig>,
        database: u32,
    ) -> (TlsDial<D>, Login) {
        let url = format!("rediss://{}/{database}", self.addr);
        let (_, login) = Endpoint::from_url(&url, Some(tls.clone())).unwrap();
        let dial = Bridge {
            raw: OwnedEndpoint {
                owner: self.owner.clone(),
                endpoint: raw,
            },
            tls,
        };
        (dial, login)
    }
}
