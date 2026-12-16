//! A pair of connected, loopback-only UDP sockets belongs to this single
//! authenticated request. The target is the relay's own device endpoint.
//! No client input is used to bind, resolve, or connect a destination.

use crate::Error;
use bytes::Bytes;
use std::{net::Ipv4Addr, time::Duration};
use tokio::{net::UdpSocket, time::timeout};

pub(crate) struct Association {
    proxy: UdpSocket,
    service: UdpSocket,
    pub(crate) port: u16,
}

impl Association {
    pub(crate) async fn reserve() -> Result<Self, Error> {
        let bind = async || {
            UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .map_err(|_| Error::Transport)
        };
        let service = bind().await?;
        let proxy = bind().await?;
        let target = service.local_addr().map_err(|_| Error::Transport)?;
        let source = proxy.local_addr().map_err(|_| Error::Transport)?;
        service
            .connect(source)
            .await
            .map_err(|_| Error::Transport)?;
        proxy.connect(target).await.map_err(|_| Error::Transport)?;
        Ok(Self {
            proxy,
            service,
            port: target.port(),
        })
    }

    pub(crate) async fn to_service(&self, body: Bytes) -> Result<Bytes, Error> {
        deliver(&self.proxy, &self.service, body).await
    }

    pub(crate) async fn deliver_response(&self, body: Bytes) -> Result<Bytes, Error> {
        deliver(&self.service, &self.proxy, body).await
    }
}

// Each direction admits exactly one datagram at a time. Never reorder or
// retry on a local drop. A short transfer, unexpected datagram or timeout
// ends the association and leaves recovery to the device state machine.
async fn deliver(from: &UdpSocket, to: &UdpSocket, bytes: Bytes) -> Result<Bytes, Error> {
    timeout(Duration::from_secs(2), async {
        if from.send(&bytes).await.map_err(|_| Error::Transport)? != bytes.len() {
            return Err(Error::Transport);
        }
        let mut received = vec![0; bytes.len() + 1];
        let count = to.recv(&mut received).await.map_err(|_| Error::Transport)?;
        if received[..count] != bytes[..] {
            return Err(Error::Protocol);
        }
        received.truncate(count);
        Ok(Bytes::from(received))
    })
    .await
    .map_err(|_| Error::Transport)?
}
