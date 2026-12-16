//! Bounded HTTPS retrieval for an explicitly configured remote OIDC JWKS.
//!
//! This adapter deliberately has no proxy, ambient trust-store, redirect, or
//! caller-header behaviour.  The operator supplies one HTTPS URI; DNS is
//! resolved once, every answer is checked before a socket is opened, and the
//! TLS handshake keeps the configured DNS name while dialing one of those
//! checked addresses.

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use bytes::Bytes;
use http::{HeaderValue, Method, Request, StatusCode, Uri, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
use tokio::{net::TcpStream, task::JoinHandle, time::timeout};
use tokio_rustls::TlsConnector;

const MAX_URL_BYTES: usize = 2048;
const MAX_DNS_RESULTS: usize = 16;
const MAX_BODY_BYTES: usize = 256 * 1024;
const REQUEST_DEADLINE: Duration = Duration::from_secs(5);
const DEFAULT_HTTPS_PORT: u16 = 443;

const INVALID_URL: &str = "remote JWKS URL is invalid";
const DOWNLOAD_FAILED: &str = "remote JWKS download failed";

/// Validate one operator-configured remote JWKS URL.
///
/// Only an HTTPS DNS hostname with an optional non-zero port and path is
/// accepted.  The returned URI is still checked again by [`download`], since
/// callers can construct an `http::Uri` without passing through this parser.
pub(super) fn validate_url(source: &str) -> Result<Uri, &'static str> {
    if source.is_empty()
        || source.len() > MAX_URL_BYTES
        || source
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
        || source.contains('#')
    {
        return Err(INVALID_URL);
    }
    let uri = source.parse::<Uri>().map_err(|_| INVALID_URL)?;
    parse_endpoint(&uri).map(|_| uri)
}

/// Download a remote JWKS using the fixed public WebPKI roots.
///
/// DNS, TCP, TLS, HTTP framing and the bounded response body all share one
/// five-second deadline.  A failed connection may move to another address
/// returned by the same DNS answer, but the host is never resolved again.
pub(super) async fn download(source: &Uri) -> Result<Vec<u8>, &'static str> {
    let endpoint = parse_endpoint(source)?;
    timeout(REQUEST_DEADLINE, async {
        let addresses = resolve_once(&endpoint).await?;
        let tls = public_client_config()?;
        download_from_addresses(&endpoint, &addresses, tls).await
    })
    .await
    .map_err(|_| DOWNLOAD_FAILED)?
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Endpoint {
    host: String,
    authority: String,
    port: u16,
    target: String,
    server_name: ServerName<'static>,
}

fn parse_endpoint(uri: &Uri) -> Result<Endpoint, &'static str> {
    if uri.scheme_str() != Some("https") || uri.query().is_some() {
        return Err(INVALID_URL);
    }
    let authority = uri.authority().ok_or(INVALID_URL)?;
    let authority_text = authority.as_str();
    if authority_text.is_empty()
        || authority_text.contains('@')
        || authority_text
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
    {
        return Err(INVALID_URL);
    }
    let host = authority.host();
    if host.is_empty()
        || host.parse::<IpAddr>().is_ok()
        || host.starts_with('[')
        || host.ends_with(']')
        || !valid_dns_hostname(host)
    {
        return Err(INVALID_URL);
    }
    let port = match authority.port_u16() {
        Some(port) => {
            if port == 0 {
                return Err(INVALID_URL);
            }
            port
        }
        None if authority_text.contains(':') => return Err(INVALID_URL),
        None => DEFAULT_HTTPS_PORT,
    };
    let server_name = ServerName::try_from(host.to_ascii_lowercase()).map_err(|_| INVALID_URL)?;
    let target = uri
        .path_and_query()
        .map(|path| path.as_str().to_owned())
        .unwrap_or_else(|| "/".to_owned());
    if !target.starts_with('/')
        || target.contains('#')
        || target.len() > MAX_URL_BYTES
        || target
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
        || authority_text
            .len()
            .saturating_add(target.len())
            .saturating_add("https://".len())
            > MAX_URL_BYTES
    {
        return Err(INVALID_URL);
    }
    Ok(Endpoint {
        host: host.to_owned(),
        authority: authority_text.to_owned(),
        port,
        target,
        server_name,
    })
}

fn valid_dns_hostname(host: &str) -> bool {
    if host.is_empty()
        || host.len() > 253
        || !host.is_ascii()
        || !host.contains('.')
        || is_ip_like_hostname(host)
    {
        return false;
    }
    host.split('.').all(|label| {
        let bytes = label.as_bytes();
        !bytes.is_empty()
            && bytes.len() <= 63
            && bytes[0].is_ascii_alphanumeric()
            && bytes[bytes.len() - 1].is_ascii_alphanumeric()
            && bytes
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
    })
}

fn is_ip_like_hostname(host: &str) -> bool {
    let labels = host.split('.').collect::<Vec<_>>();
    labels.len() >= 4
        && labels[..4].iter().all(|label| {
            !label.is_empty()
                && label.bytes().all(|byte| byte.is_ascii_digit())
                && label.parse::<u16>().is_ok_and(|value| value <= 255)
        })
}

async fn resolve_once(endpoint: &Endpoint) -> Result<Vec<SocketAddr>, &'static str> {
    let resolved = tokio::net::lookup_host((endpoint.host.as_str(), endpoint.port))
        .await
        .map_err(|_| DOWNLOAD_FAILED)?;
    let mut addresses = Vec::new();
    for address in resolved {
        if !is_public_unicast(address.ip()) {
            return Err(DOWNLOAD_FAILED);
        }
        if !addresses.contains(&address) {
            addresses.push(address);
            if addresses.len() > MAX_DNS_RESULTS {
                return Err(DOWNLOAD_FAILED);
            }
        }
    }
    if addresses.is_empty() {
        return Err(DOWNLOAD_FAILED);
    }
    Ok(addresses)
}

fn is_public_unicast(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => is_public_ipv4(address),
        IpAddr::V6(address) => is_public_ipv6(address),
    }
}

fn is_public_ipv4(address: Ipv4Addr) -> bool {
    let octets = address.octets();
    let first = octets[0];
    let second = octets[1];
    let third = octets[2];
    !(first == 0
        || first == 10
        || (first == 100 && (64..=127).contains(&second))
        || first == 127
        || (first == 169 && second == 254)
        || (first == 172 && (16..=31).contains(&second))
        || (first == 192 && second == 0)
        || (first == 192 && second == 31 && third == 196)
        || (first == 192 && second == 52 && third == 193)
        || (first == 192 && second == 88 && third == 99)
        || (first == 192 && second == 168)
        || (first == 192 && second == 175 && third == 48)
        || (first == 198 && (18..=19).contains(&second))
        || (first == 198 && second == 51 && third == 100)
        || (first == 203 && second == 0 && third == 113)
        || (first == 233 && second == 252 && third == 0)
        || first >= 224)
}

fn is_public_ipv6(address: Ipv6Addr) -> bool {
    if address.to_ipv4_mapped().is_some() {
        return false;
    }
    let segments = address.segments();
    let first = segments[0];
    let second = segments[1];
    let third = segments[2];
    !(address.is_unspecified()
        || address.is_loopback()
        || (first & 0xfe00) == 0xfc00
        || (first & 0xffc0) == 0xfe80
        || (first & 0xff00) == 0xff00
        || (first == 0x2001 && second == 0x0db8)
        || (first == 0x2001 && second == 0x0000)
        || (first == 0x2001 && second == 0x0001 && third == 0)
        || (first == 0x2001 && second == 0x0002 && third == 0)
        || (first == 0x2001 && second == 0x0003)
        || (first == 0x2001 && second == 0x0004 && third == 0x0112)
        || (first == 0x2001 && second == 0x0010)
        || (first == 0x2001 && second == 0x0020)
        || (first == 0x2001 && second == 0x0030)
        || first == 0x2002
        || (first & 0xfff0) == 0x3ff0
        || (first == 0x5f00)
        || (first == 0x0064 && second == 0xff9b)
        || (first == 0x0100 && second == 0))
}

fn public_client_config() -> Result<Arc<ClientConfig>, &'static str> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut config = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .map_err(|_| DOWNLOAD_FAILED)?
    .with_root_certificates(roots)
    .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config.resumption = rustls::client::Resumption::disabled();
    config.enable_early_data = false;
    Ok(Arc::new(config))
}

async fn download_from_addresses(
    endpoint: &Endpoint,
    addresses: &[SocketAddr],
    tls: Arc<ClientConfig>,
) -> Result<Vec<u8>, &'static str> {
    let connector = TlsConnector::from(tls);
    for address in addresses {
        let tcp = match TcpStream::connect(*address).await {
            Ok(tcp) => tcp,
            Err(_) => continue,
        };
        if tcp.set_nodelay(true).is_err() {
            continue;
        }
        let tls = match connector.connect(endpoint.server_name.clone(), tcp).await {
            Ok(tls) => tls,
            Err(_) => continue,
        };
        return fetch_http(endpoint, tls).await;
    }
    Err(DOWNLOAD_FAILED)
}

async fn fetch_http(
    endpoint: &Endpoint,
    tls: tokio_rustls::client::TlsStream<TcpStream>,
) -> Result<Vec<u8>, &'static str> {
    let (mut sender, connection) = http1::handshake(TokioIo::new(tls))
        .await
        .map_err(|_| DOWNLOAD_FAILED)?;
    let mut driver = ConnectionDriver::spawn(connection);
    let result = async {
        let request = Request::builder()
            .method(Method::GET)
            .uri(&endpoint.target)
            .header(
                header::HOST,
                HeaderValue::try_from(endpoint.authority.as_str()).map_err(|_| DOWNLOAD_FAILED)?,
            )
            .header(header::ACCEPT, "application/jwk-set+json, application/json")
            .body(Full::<Bytes>::new(Bytes::new()))
            .map_err(|_| DOWNLOAD_FAILED)?;
        let response = sender
            .send_request(request)
            .await
            .map_err(|_| DOWNLOAD_FAILED)?;
        if response.status() != StatusCode::OK
            || response.headers().contains_key(header::CONTENT_ENCODING)
            || response.headers().contains_key(header::LOCATION)
        {
            return Err(DOWNLOAD_FAILED);
        }
        let mut content_lengths = response.headers().get_all(header::CONTENT_LENGTH).iter();
        if let Some(value) = content_lengths.next() {
            if content_lengths.next().is_some() {
                return Err(DOWNLOAD_FAILED);
            }
            let length = value
                .to_str()
                .ok()
                .and_then(|value| value.parse::<usize>().ok())
                .ok_or(DOWNLOAD_FAILED)?;
            if length > MAX_BODY_BYTES {
                return Err(DOWNLOAD_FAILED);
            }
        }
        let body = Limited::new(response.into_body(), MAX_BODY_BYTES)
            .collect()
            .await
            .map_err(|_| DOWNLOAD_FAILED)?
            .to_bytes();
        Ok(body.to_vec())
    }
    .await;
    driver.stop().await;
    result
}

struct ConnectionDriver {
    task: Option<JoinHandle<Result<(), hyper::Error>>>,
}

impl ConnectionDriver {
    fn spawn<I>(connection: hyper::client::conn::http1::Connection<I, Full<Bytes>>) -> Self
    where
        I: hyper::rt::Read + hyper::rt::Write + Send + Unpin + 'static,
    {
        Self {
            task: Some(tokio::spawn(connection)),
        }
    }

    async fn stop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
            let _ = task.await;
        }
    }
}

impl Drop for ConnectionDriver {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use hyper::{Response, body::Incoming, server::conn::http1, service::service_fn};
    use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair};
    use rustls::{ServerConfig, pki_types::PrivateKeyDer};
    use std::convert::Infallible;
    use tokio::{net::TcpListener, time::sleep};
    use tokio_rustls::TlsAcceptor;

    const TEST_HOST: &str = "example.test";

    #[test]
    fn validates_only_https_dns_urls_without_ambient_authority() {
        let valid = validate_url("https://EXAMPLE.test:8443/.well-known/jwks.json")
            .expect("valid HTTPS DNS URL");
        assert_eq!(valid.scheme_str(), Some("https"));
        assert_eq!(valid.authority().expect("authority").host(), "EXAMPLE.test");
        assert_eq!(valid.path(), "/.well-known/jwks.json");

        for source in [
            "",
            "http://example.test/jwks",
            "https://localhost/jwks",
            "https://issuer/jwks",
            "https://127.0.0.1/jwks",
            "https://[::1]/jwks",
            "https://user@example.test/jwks",
            "https://example.test/jwks?x=1",
            "https://example.test/jwks#fragment",
            "https://*.example.test/jwks",
            "https://example..test/jwks",
            "https://127.0.0.1.example/jwks",
            "https://-example.test/jwks",
            "https://example-.test/jwks",
            "https://example.test:0/jwks",
            "https://example.test:bad/jwks",
            "https://example.test/jwks\n",
        ] {
            assert!(validate_url(source).is_err(), "accepted {source:?}");
        }
    }

    #[test]
    fn refuses_non_public_dns_answers() {
        for source in [
            "0.0.0.0",
            "10.0.0.1",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "192.168.0.1",
            "192.0.2.1",
            "198.51.100.1",
            "203.0.113.1",
            "233.252.0.1",
            "224.0.0.1",
            "::1",
            "fc00::1",
            "fe80::1",
            "ff02::1",
            "2001:db8::1",
            "64:ff9b::1",
            "2001:4:112::1",
        ] {
            let address = source.parse().expect("IP fixture");
            assert!(!is_public_unicast(address), "accepted {source}");
        }
        assert!(is_public_unicast("1.1.1.1".parse().expect("public IPv4")));
        assert!(is_public_unicast(
            "2606:4700:4700::1111".parse().expect("public IPv6")
        ));
    }

    #[derive(Clone)]
    enum ResponseMode {
        Body(Vec<u8>),
        Redirect,
        Delay(Duration),
        Encoded,
    }

    struct TestServer {
        address: SocketAddr,
        certificate_der: Vec<u8>,
        task: Option<JoinHandle<()>>,
    }

    impl TestServer {
        async fn start(mode: ResponseMode) -> Self {
            let key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).expect("test TLS key");
            let mut params =
                CertificateParams::new(vec![TEST_HOST.to_owned()]).expect("test params");
            let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
            ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            let signer = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).unwrap();
            let ca = ca_params.self_signed(&signer).unwrap();
            params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
            let certificate = params
                .signed_by(
                    &key,
                    &rcgen::Issuer::from_ca_cert_der(ca.der(), &signer)
                        .expect("synthetic certificate authority"),
                )
                .expect("test certificate");
            let certificate_der = ca.der().to_vec();
            let key = PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
                key.serialize_der(),
            ));
            let mut server = ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS versions")
            .with_no_client_auth()
            .with_single_cert(vec![certificate.der().clone()], key)
            .expect("test server certificate");
            server.alpn_protocols = vec![b"http/1.1".to_vec()];
            let acceptor = TlsAcceptor::from(Arc::new(server));
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("test listener");
            let address = listener.local_addr().expect("test address");
            let task = tokio::spawn(async move {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                let Ok(stream) = acceptor.accept(stream).await else {
                    return;
                };
                let service = service_fn(move |_request: Request<Incoming>| {
                    let mode = mode.clone();
                    async move {
                        let response = match mode {
                            ResponseMode::Body(body) => Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::from(body)))
                                .expect("body response"),
                            ResponseMode::Redirect => Response::builder()
                                .status(StatusCode::FOUND)
                                .header(header::LOCATION, "https://other.example/jwks")
                                .body(Full::new(Bytes::new()))
                                .expect("redirect response"),
                            ResponseMode::Delay(duration) => {
                                sleep(duration).await;
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .body(Full::new(Bytes::from_static(b"{}")))
                                    .expect("delayed response")
                            }
                            ResponseMode::Encoded => Response::builder()
                                .status(StatusCode::OK)
                                .header(header::CONTENT_ENCODING, "gzip")
                                .body(Full::new(Bytes::from_static(b"{}")))
                                .expect("encoded response"),
                        };
                        Ok::<_, Infallible>(response)
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
            Self {
                address,
                certificate_der,
                task: Some(task),
            }
        }

        async fn stop(mut self) {
            if let Some(task) = self.task.take() {
                task.abort();
                let _ = task.await;
            }
        }
    }

    impl Drop for TestServer {
        fn drop(&mut self) {
            if let Some(task) = self.task.take() {
                task.abort();
            }
        }
    }

    fn test_client_config(certificate: &[u8]) -> Arc<ClientConfig> {
        let mut roots = RootCertStore::empty();
        roots
            .add(rustls::pki_types::CertificateDer::from(
                certificate.to_vec(),
            ))
            .expect("test root");
        let mut config = ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        config.resumption = rustls::client::Resumption::disabled();
        Arc::new(config)
    }

    async fn download_at(
        source: &str,
        address: SocketAddr,
        tls: Arc<ClientConfig>,
        deadline: Duration,
    ) -> Result<Vec<u8>, &'static str> {
        let uri = validate_url(source).expect("test source URL");
        let endpoint = parse_endpoint(&uri).expect("test endpoint");
        timeout(
            deadline,
            download_from_addresses(&endpoint, &[address], tls),
        )
        .await
        .map_err(|_| DOWNLOAD_FAILED)?
    }

    #[tokio::test]
    async fn downloads_over_pinned_tls_and_bounds_the_response() {
        let server = TestServer::start(ResponseMode::Body(b"{\"keys\":[]}".to_vec())).await;
        let result = download_at(
            "https://example.test/jwks",
            server.address,
            test_client_config(&server.certificate_der),
            Duration::from_secs(1),
        )
        .await;
        server.stop().await;
        assert_eq!(result.expect("JWKS response"), b"{\"keys\":[]}");
    }

    #[tokio::test]
    async fn rejects_wrong_tls_redirect_encoding_and_timeout() {
        let wrong_name = TestServer::start(ResponseMode::Body(b"{}".to_vec())).await;
        let wrong = download_at(
            "https://wrong.example.test/jwks",
            wrong_name.address,
            test_client_config(&wrong_name.certificate_der),
            Duration::from_secs(1),
        )
        .await;
        wrong_name.stop().await;
        assert_eq!(wrong, Err(DOWNLOAD_FAILED));

        let redirect = TestServer::start(ResponseMode::Redirect).await;
        let redirected = download_at(
            "https://example.test/jwks",
            redirect.address,
            test_client_config(&redirect.certificate_der),
            Duration::from_secs(1),
        )
        .await;
        redirect.stop().await;
        assert_eq!(redirected, Err(DOWNLOAD_FAILED));

        let encoded = TestServer::start(ResponseMode::Encoded).await;
        let encoded_result = download_at(
            "https://example.test/jwks",
            encoded.address,
            test_client_config(&encoded.certificate_der),
            Duration::from_secs(1),
        )
        .await;
        encoded.stop().await;
        assert_eq!(encoded_result, Err(DOWNLOAD_FAILED));

        let slow = TestServer::start(ResponseMode::Delay(Duration::from_millis(100))).await;
        let timed_out = download_at(
            "https://example.test/jwks",
            slow.address,
            test_client_config(&slow.certificate_der),
            Duration::from_millis(20),
        )
        .await;
        slow.stop().await;
        assert_eq!(timed_out, Err(DOWNLOAD_FAILED));
    }

    #[tokio::test]
    async fn rejects_a_body_over_the_256_kibibyte_ceiling() {
        let server = TestServer::start(ResponseMode::Body(vec![b'x'; MAX_BODY_BYTES + 1])).await;
        let result = download_at(
            "https://example.test/jwks",
            server.address,
            test_client_config(&server.certificate_der),
            Duration::from_secs(1),
        )
        .await;
        server.stop().await;
        assert_eq!(result, Err(DOWNLOAD_FAILED));
    }
}
