//! How a lane gets a connection whose Redis has been checked.
//!
//! There are two ways, and both end in the same: a connection to a primary
//! that answered PING and said its `run_id`, or a failure with the same stage
//! and class for the operator.

use std::{fmt, future::Future, pin::Pin, sync::Arc};

use redis_transport::{
    ConnectConfig, Dial, Endpoint, Error, Factory, Fresh, Kind, Request, Shared, SharedConfig,
    Stage, TlsFailure, Value, Verify,
};
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use tokio::time::Instant;

use super::{
    REDIS_CONNECT_TIMEOUT, REDIS_OPERATION_TIMEOUT, batch::BatchedConnection,
    catalog_connection_error, cluster_routing::ClusterConnector, open_verified_connection_with,
    parse_redis_run_id, transport,
};
use crate::{
    CatalogError,
    error::{CatalogConnectionError, CatalogConnectionFailure, CatalogConnectionStage},
};

/// Opens the connections of a lane, the first and every later one.
#[derive(Clone)]
pub(super) enum Connector {
    RedisRs(Arc<RedisRs>),
    Transport(Arc<dyn Opens>),
    Cluster(Arc<ClusterConnector>),
}

pub(super) struct RedisRs {
    pub(super) client: redis::Client,
    /// Production has `connection_config(REDIS_CONNECT_TIMEOUT)`.
    pub(super) config: redis::AsyncConnectionConfig,
}

/// A [`Factory`] whatever it dials.
pub(super) trait Opens: Send + Sync {
    fn open(&self) -> Opening<'_>;
}

type Opening<'a> =
    Pin<Box<dyn Future<Output = Result<(Shared, String), CatalogConnectionError>> + Send + 'a>>;

impl Connector {
    pub(super) fn same(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::RedisRs(a), Self::RedisRs(b)) => Arc::ptr_eq(a, b),
            (Self::Transport(a), Self::Transport(b)) => Arc::ptr_eq(a, b),
            (Self::Cluster(a), Self::Cluster(b)) => Arc::ptr_eq(a, b),
            _ => false,
        }
    }

    pub(super) fn redis_rs(client: redis::Client, config: redis::AsyncConnectionConfig) -> Self {
        Self::RedisRs(Arc::new(RedisRs { client, config }))
    }

    pub(super) fn cluster(router: Arc<ClusterConnector>) -> Self {
        Self::Cluster(router)
    }

    /// `redis-transport` to the same server with the same login and files.
    pub(super) fn transport(
        redis_url: &str,
        certificates: Option<&redis::TlsCertificates>,
    ) -> Result<Self, CatalogError> {
        let encrypted = redis_url.starts_with("rediss:") || redis_url.starts_with("valkeys:");
        let tls = match (encrypted, certificates) {
            (true, certificates) => Some(Arc::new(client_config(certificates)?)),
            (false, None) => None,
            (false, Some(_)) => return Err(CatalogError::InvalidInput("Redis TLS without rediss")),
        };
        let (endpoint, login) = Endpoint::from_url(redis_url, tls)
            .map_err(|error| CatalogError::Database(transport::translate(&error)))?;
        let factory = Factory::new(endpoint, login, RunId, connect_config());
        Ok(Self::Transport(Arc::new(factory)))
    }

    pub(super) async fn open(&self) -> Result<(BatchedConnection, String), CatalogConnectionError> {
        match self {
            Self::RedisRs(with) => {
                let opening = open_verified_connection_with(&with.client, &with.config);
                let (connection, run_id) = opening.await?;
                Ok((BatchedConnection::new(connection), run_id))
            }
            Self::Transport(factory) => {
                let (shared, run_id) = factory.open().await?;
                // Not asked for by a lane's callers: redis-rs keeps it to
                // itself, and a lane has the database of its URL.
                Ok((BatchedConnection::over(shared, 0), run_id))
            }
            Self::Cluster(router) => {
                let (connection, run_id) = router.open().await?;
                Ok((BatchedConnection::new(connection), run_id))
            }
        }
    }
}

impl fmt::Debug for Connector {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::RedisRs(_) => "RedisRs",
            Self::Transport(_) => "Transport",
            Self::Cluster(_) => "Cluster",
        })
    }
}

fn connect_config() -> ConnectConfig {
    ConnectConfig {
        budget: REDIS_CONNECT_TIMEOUT,
        step: REDIS_OPERATION_TIMEOUT,
        ..ConnectConfig::default()
    }
}

fn shared_config() -> SharedConfig {
    SharedConfig {
        silence: REDIS_OPERATION_TIMEOUT,
        ..SharedConfig::default()
    }
}

/// The trust and the identity that redis-rs makes of the same files.
fn client_config(
    certificates: Option<&redis::TlsCertificates>,
) -> Result<ClientConfig, CatalogError> {
    const ROOTS: CatalogError = CatalogError::InvalidInput("Redis TLS root certificate PEM");
    const IDENTITY: CatalogError = CatalogError::InvalidInput("Redis TLS client identity PEM");
    let mut roots = RootCertStore::empty();
    match certificates.and_then(|files| files.root_cert.as_deref()) {
        Some(pem) => {
            for certificate in CertificateDer::pem_slice_iter(pem) {
                let certificate = certificate.map_err(|_| ROOTS)?;
                roots.add(certificate).map_err(|_| ROOTS)?;
            }
        }
        None => roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| CatalogError::InvalidInput("Redis TLS versions"))?
        .with_root_certificates(roots);
    let Some(identity) = certificates.and_then(|files| files.client_tls.as_ref()) else {
        return Ok(config.with_no_client_auth());
    };
    let chain = CertificateDer::pem_slice_iter(&identity.client_cert)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| IDENTITY)?;
    let key = PrivateKeyDer::from_pem_slice(&identity.client_key).map_err(|_| IDENTITY)?;
    config
        .with_client_auth_cert(chain, key)
        .map_err(|_| IDENTITY)
}

/// PING, and the run that INFO names.
pub(super) struct RunId;

impl Verify for RunId {
    type Identity = String;

    async fn verify(&self, connection: &mut Fresh<'_>) -> Result<String, Error> {
        connection.run(Request::new("PING")).await?;
        let info = connection.run(Request::new("INFO").arg("server")).await?;
        let text = match info.value() {
            Value::Bulk(text) => std::str::from_utf8(text).ok(),
            _ => None,
        };
        text.and_then(|text| parse_redis_run_id(text).ok())
            .ok_or(Error::refused("no run id in INFO"))
    }
}

impl<D: Dial> Opens for Factory<RunId, D> {
    fn open(&self) -> Opening<'_> {
        Box::pin(async move {
            let checks = REDIS_OPERATION_TIMEOUT * 2;
            let deadline = Instant::now() + REDIS_CONNECT_TIMEOUT + checks;
            let connection = self
                .connect_with_verification_budget(deadline, checks)
                .await
                .map_err(|error| stage(&error))?;
            Ok(connection.share(shared_config()))
        })
    }
}

/// The step at which it failed, and its class as redis-rs's error has it.
fn stage(error: &Error) -> CatalogConnectionError {
    let source = CatalogError::Database(match error.kind() {
        Kind::Io(_) if error.stage() == Stage::Resolve => {
            std::io::Error::other(crate::error::DnsLookupFailed).into()
        }
        _ => transport::translate(error),
    });
    let stage = match error.stage() {
        Stage::Verify(0) => CatalogConnectionStage::Ping,
        Stage::Verify(1) => CatalogConnectionStage::PrimaryIdentity,
        // INFO was answered, and names no run.
        Stage::Verify(_) => {
            let source = CatalogError::InvalidInput("Redis server run id");
            return catalog_connection_error(CatalogConnectionStage::PrimaryIdentity, source)
                .with_failure(CatalogConnectionFailure::InvalidReply);
        }
        _ => CatalogConnectionStage::ConnectionEstablishment,
    };
    let failed = catalog_connection_error(stage, source);
    match error.kind() {
        Kind::Tls(TlsFailure::Certificate) => {
            failed.with_failure(CatalogConnectionFailure::TlsCertificate)
        }
        Kind::Tls(TlsFailure::Alert) => failed.with_failure(CatalogConnectionFailure::TlsAlert),
        Kind::Tls(TlsFailure::Other) => failed.with_failure(CatalogConnectionFailure::Tls),
        _ => failed,
    }
}

#[cfg(test)]
pub(super) use super::carriers::{Over, with_each_carrier};

#[cfg(test)]
impl Connector {
    pub(super) fn over(dial: impl Dial) -> Self {
        let login = redis_transport::Login::default();
        Self::Transport(Arc::new(Factory::new(dial, login, RunId, connect_config())))
    }
}

#[cfg(test)]
impl Over {
    pub(super) fn connector(self, url: &str) -> Connector {
        match self {
            Self::RedisRs => Connector::redis_rs(
                redis::Client::open(url).expect("fake authority URL"),
                super::connection_config(REDIS_CONNECT_TIMEOUT),
            ),
            Self::Transport => Connector::transport(url, None).expect("fake authority URL"),
        }
    }

    pub(super) async fn set(self, catalog: &super::RedisCatalog) {
        if self == Self::Transport {
            let all = super::RedisTransport::Authorization;
            catalog.use_transport(all).await.expect("the other carrier");
        }
    }
}

#[cfg(test)]
mod tests {
    use mesh_test_support::resp::parse_command;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    use super::*;

    /// A server that has one answer for each command, or closes.
    async fn serve(listener: TcpListener, answer: fn(&str) -> Option<String>) {
        while let Ok((mut stream, _)) = listener.accept().await {
            let (mut input, mut buffer) = (Vec::new(), [0; 1024]);
            'connection: while let Ok(count @ 1..) = stream.read(&mut buffer).await {
                input.extend_from_slice(&buffer[..count]);
                while let Some((command, consumed)) = parse_command(&input) {
                    input.drain(..consumed);
                    let Some(answer) = answer(&command.name) else {
                        break 'connection;
                    };
                    if stream.write_all(answer.as_bytes()).await.is_err() {
                        break 'connection;
                    }
                }
            }
        }
    }

    fn good(command: &str) -> Option<String> {
        const INFO: &str = "# Server\r\nrun_id:run-a\r\n";
        Some(match command {
            "PING" => "+PONG\r\n".into(),
            "INFO" => format!("${}\r\n{INFO}\r\n", INFO.len()),
            _ => "+OK\r\n".into(),
        })
    }

    #[tokio::test(start_paused = true)]
    async fn verification_has_its_own_budget_after_a_slow_dial() {
        use std::time::Duration;
        struct Slow;
        impl Dial for Slow {
            type Stream = tokio::io::DuplexStream;
            async fn dial(&self, deadline: Instant) -> Result<Self::Stream, Error> {
                assert_eq!(deadline - Instant::now(), REDIS_CONNECT_TIMEOUT);
                tokio::time::sleep(Duration::from_secs(9)).await;
                let (stream, mut peer) = tokio::io::duplex(4096);
                tokio::spawn(async move {
                    let mut bytes = [0; 1024];
                    for command in ["PING", "INFO"] {
                        assert!(peer.read(&mut bytes).await.unwrap() > 0);
                        tokio::time::sleep(Duration::from_millis(750)).await;
                        peer.write_all(good(command).unwrap().as_bytes())
                            .await
                            .unwrap();
                    }
                });
                Ok(stream)
            }
        }
        let (_, run) = Connector::over(Slow).open().await.unwrap();
        assert_eq!(run, "run-a");
    }

    /// What an operator reads about a start that failed is the same, step
    /// and class, whoever opens the connection.
    #[tokio::test]
    async fn a_failure_has_the_same_stage_and_class() {
        type Answers = fn(&str) -> Option<String>;
        let cases: [(&str, Answers); 12] = [
            ("good", good),
            ("closes", |_| None),
            ("no ping", |it| (it != "PING").then(|| good(it)).flatten()),
            ("no info", |it| (it != "INFO").then(|| good(it)).flatten()),
            ("wrong password", |it| match it {
                "AUTH" => Some("-WRONGPASS invalid\r\n".into()),
                it => good(it),
            }),
            ("needs a login", |it| match it {
                "PING" => Some("-NOAUTH Authentication required.\r\n".into()),
                it => good(it),
            }),
            ("may not ping", |it| match it {
                "PING" => Some("-NOPERM no\r\n".into()),
                it => good(it),
            }),
            ("may not ask", |it| match it {
                "INFO" => Some("-NOPERM no\r\n".into()),
                it => good(it),
            }),
            ("loads", |it| match it {
                "PING" => Some("-LOADING Redis is loading\r\n".into()),
                it => good(it),
            }),
            ("no run", |it| match it {
                "INFO" => Some("$9\r\n# Server\n\r\n".into()),
                it => good(it),
            }),
            ("a list", |it| match it {
                "INFO" => Some("*1\r\n$1\r\nx\r\n".into()),
                it => good(it),
            }),
            ("no Redis", |_| Some("HTTP/1.1 400 Bad Request\r\n".into())),
        ];
        for (name, answers) in cases {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let server = tokio::spawn(serve(listener, answers));
            let url = format!("redis://{}{address}/", concat!("user:", "word@"));
            let mut told = Vec::new();
            for over in [Over::RedisRs, Over::Transport] {
                let opened = over.connector(&url).open().await;
                told.push(match opened {
                    Ok((_, run_id)) => run_id,
                    Err(error) => error.to_string(),
                });
            }
            server.abort();
            assert_eq!(told[0], told[1], "{name}");
        }
        // Nobody listens, and there is no such name.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        for (url, class) in [
            (format!("redis://127.0.0.1:{port}"), "class=refused"),
            ("redis://nobody.invalid:6379".to_owned(), "class=dns"),
        ] {
            for over in [Over::RedisRs, Over::Transport] {
                let Err(error) = over.connector(&url).open().await else {
                    panic!("{over:?} has a connection to {url}");
                };
                let told = error.to_string();
                assert!(told.contains("stage=connection_establishment"), "{told}");
                assert!(told.ends_with(class), "{over:?}: {told}");
            }
        }
    }
}
