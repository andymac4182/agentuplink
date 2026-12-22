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
        let mut received = Vec::new();
        deliver(&self.proxy, &self.service, &body, &mut received).await?;
        Ok(Bytes::from(received))
    }

    pub(crate) async fn deliver_response(
        &self,
        body: &[u8],
        received: &mut Vec<u8>,
    ) -> Result<(), Error> {
        deliver(&self.service, &self.proxy, body, received).await
    }
}

// Each direction admits exactly one datagram at a time. Never reorder or
// retry on a local drop. A short transfer, unexpected datagram or timeout
// ends the association and leaves recovery to the device state machine.
async fn deliver(
    from: &UdpSocket,
    to: &UdpSocket,
    bytes: &[u8],
    received: &mut Vec<u8>,
) -> Result<(), Error> {
    // One extra byte makes a longer datagram distinguishable from a
    // matching prefix. Reuse the scratch space for subsequent fragments.
    let size = bytes.len().checked_add(1).ok_or(Error::Limit)?;
    if received.len() < size {
        received
            .try_reserve_exact(size - received.len())
            .map_err(|_| Error::Limit)?;
    }
    received.resize(size, 0);
    timeout(Duration::from_secs(2), async {
        if from.send(bytes).await.map_err(|_| Error::Transport)? != bytes.len() {
            return Err(Error::Transport);
        }
        let count = to.recv(received).await.map_err(|_| Error::Transport)?;
        if &received[..count] != bytes {
            return Err(Error::Protocol);
        }
        received.truncate(count);
        Ok(())
    })
    .await
    .map_err(|_| Error::Transport)?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn responses_reuse_the_receive_buffer_without_repeating_a_fragment_tail() {
        let target = Association::reserve().await.unwrap();
        let mut received = Vec::new();
        let full = vec![0x5a; 8193];
        target.deliver_response(&full, &mut received).await.unwrap();
        assert_eq!(received, full);
        let storage = received.as_ptr();
        for body in [&[0x80, 0x41][..], &full, &[0x88][..]] {
            target.deliver_response(body, &mut received).await.unwrap();
            assert_eq!(received, body);
            assert_eq!(received.as_ptr(), storage);
        }
    }

    #[tokio::test]
    async fn longer_datagram_with_matching_prefix_still_fails() {
        let target = Association::reserve().await.unwrap();
        let mut received = Vec::new();
        target.service.send(b"prefix!").await.unwrap();
        assert!(matches!(
            target.deliver_response(b"prefix", &mut received).await,
            Err(Error::Protocol)
        ));
    }
}
