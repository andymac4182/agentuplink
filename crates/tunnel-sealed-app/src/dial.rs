//! The way to the relay.

use std::{io, net::SocketAddr, sync::Arc, time::Duration};

use futures_util::{StreamExt, stream::FuturesUnordered};
use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
use tokio::net::TcpStream;
use tokio_rustls::{TlsConnector, client::TlsStream};

/// Before the next address is tried beside one that says nothing.  A phone
/// often has an IPv6 address on a network that carries none.
const NEXT_ADDRESS: Duration = Duration::from_millis(250);

/// How the app checks the relay.  Nothing that is sealed hangs on it.
///
/// # Errors
/// `more` that is no PEM.
pub(crate) fn tls(more: Option<&str>) -> io::Result<Arc<rustls::ClientConfig>> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    for root in CertificateDer::pem_slice_iter(more.unwrap_or_default().as_bytes()) {
        let root = root.map_err(io::Error::other)?;
        roots.add(root).map_err(io::Error::other)?;
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(io::Error::other)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

/// `hostname` may end in a port.
pub(crate) async fn dial(
    hostname: &str,
    tls: Arc<rustls::ClientConfig>,
) -> io::Result<TlsStream<TcpStream>> {
    let (host, port) = match hostname.rsplit_once(':') {
        Some((host, port)) => (host, port.parse().map_err(io::Error::other)?),
        None => (hostname, 443),
    };
    let name = ServerName::try_from(host.to_owned()).map_err(io::Error::other)?;
    let addresses = tokio::net::lookup_host((host, port)).await?;
    let stream = first_of(in_turn(addresses.collect())).await?;
    stream.set_nodelay(true)?;
    TlsConnector::from(tls).connect(name, stream).await
}

/// One of each kind after the other, beginning with the system's first.
fn in_turn(addresses: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let first = addresses.first().is_some_and(SocketAddr::is_ipv6);
    let (some, others): (Vec<_>, Vec<_>) =
        addresses.into_iter().partition(|it| it.is_ipv6() == first);
    let mut others = others.into_iter();
    let mut all = Vec::new();
    for one in some {
        all.push(one);
        all.extend(others.next());
    }
    all.extend(others);
    all
}

async fn first_of(addresses: Vec<SocketAddr>) -> io::Result<TcpStream> {
    let mut rest = addresses.into_iter();
    let mut trying = FuturesUnordered::new();
    let mut last = io::Error::from(io::ErrorKind::NotFound);
    loop {
        if let Some(address) = rest.next() {
            trying.push(TcpStream::connect(address));
        } else if trying.is_empty() {
            return Err(last);
        }
        let more = rest.len() > 0;
        tokio::select! {
            Some(done) = trying.next() => match done {
                Ok(stream) => return Ok(stream),
                Err(error) => last = error,
            },
            () = tokio::time::sleep(NEXT_ADDRESS), if more => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_kinds_of_address_get_a_turn() {
        let all = |text: &[&str]| -> Vec<SocketAddr> {
            text.iter().map(|it| it.parse().unwrap()).collect()
        };
        assert_eq!(
            in_turn(all(&["[::1]:1", "[::2]:1", "[::3]:1", "1.1.1.1:1"])),
            all(&["[::1]:1", "1.1.1.1:1", "[::2]:1", "[::3]:1"])
        );
        assert_eq!(in_turn(Vec::new()), Vec::new());
    }

    #[tokio::test]
    async fn an_address_that_says_no_costs_no_time() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let there = listener.local_addr().unwrap();
        let gone = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed = gone.local_addr().unwrap();
        drop(gone);
        let stream = first_of(vec![closed, there]).await.unwrap();
        assert_eq!(stream.peer_addr().unwrap(), there);
        assert!(first_of(vec![closed]).await.is_err());
        assert!(first_of(Vec::new()).await.is_err());
    }
}
