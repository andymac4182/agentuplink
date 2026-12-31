//! Open Redis connections through `redis-transport` and verify each primary.

use std::{
    future::Future,
    pin::Pin,
    sync::{Arc, OnceLock},
    time::Duration,
};

use redis_transport::{
    ConnectConfig, Dial, Endpoint, Error, Factory, Fresh, Kind, LeaseConfig, Leased, Leases, Login,
    Request, SharedConfig, Stage, Stream, TlsFailure, Value, Verify,
};
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use tokio::time::Instant;

use super::{
    REDIS_CONNECT_TIMEOUT, REDIS_OPERATION_TIMEOUT, RedisTlsOptions, batch::BatchedConnection,
    cluster_routing::ClusterConnector,
};
use crate::{
    CatalogError,
    error::{CatalogConnectionError, CatalogConnectionFailure, CatalogConnectionStage},
};

/// Opens the connections of a lane, the first and every later one.
#[derive(Clone)]
pub(super) struct Connector {
    opens: Arc<dyn Opens>,
    recovery_factory: Option<Arc<Factory<RunId, Endpoint>>>,
    recovery: Arc<OnceLock<Leases<Stream, String>>>,
}

pub(super) type RecoveryLease = Leased<Stream, String>;

pub(super) trait Opens: Send + Sync {
    fn open(&self) -> Opening<'_>;
}

pub(super) type Opening<'a> = Pin<
    Box<
        dyn Future<Output = Result<(BatchedConnection, String), CatalogConnectionError>>
            + Send
            + 'a,
    >,
>;

impl Connector {
    #[cfg(test)]
    pub(super) fn same(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.opens, &other.opens)
    }

    pub(super) fn transport(
        redis_url: &str,
        tls: Option<&RedisTlsOptions>,
    ) -> Result<Self, CatalogError> {
        let (endpoint, login, _) = transport_parts(redis_url, tls)?;
        let factory = Arc::new(Factory::new(endpoint, login, RunId, connect_config()));
        let opens: Arc<dyn Opens> = factory.clone();
        Ok(Self {
            opens,
            recovery_factory: Some(factory),
            recovery: Arc::new(OnceLock::new()),
        })
    }

    pub(super) fn cluster(router: Arc<ClusterConnector>) -> Self {
        let opens: Arc<dyn Opens> = router;
        Self {
            opens,
            recovery_factory: None,
            recovery: Arc::new(OnceLock::new()),
        }
    }

    pub(super) async fn open(&self) -> Result<(BatchedConnection, String), CatalogConnectionError> {
        self.opens.open().await
    }

    pub(super) async fn recovery_lease(
        &self,
        deadline: Instant,
    ) -> Result<RecoveryLease, CatalogError> {
        let factory = self
            .recovery_factory
            .as_ref()
            .ok_or(CatalogError::InvalidInput(
                "Redis recovery lease unavailable",
            ))?;
        let leases = self.recovery.get_or_init(|| {
            Leases::new(
                Arc::clone(factory),
                LeaseConfig {
                    connections: 1,
                    waiting: 16,
                    idle: Duration::from_secs(30),
                    ..LeaseConfig::default()
                },
            )
        });
        leases.lease(deadline).await.map_err(CatalogError::from)
    }
}

impl std::fmt::Debug for Connector {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("RedisTransport")
    }
}

pub(super) fn transport_parts(
    redis_url: &str,
    tls: Option<&RedisTlsOptions>,
) -> Result<(Endpoint, Login, Option<Arc<ClientConfig>>), CatalogError> {
    let encrypted = redis_url.starts_with("rediss://") || redis_url.starts_with("valkeys://");
    let client_config = match (encrypted, tls) {
        (true, tls) => Some(Arc::new(client_config(tls)?)),
        (false, None) => None,
        (false, Some(_)) => {
            return Err(CatalogError::InvalidInput("Redis TLS without rediss"));
        }
    };
    let (endpoint, login) = Endpoint::from_url(redis_url, client_config.clone())?;
    Ok((endpoint, login, client_config))
}

fn client_config(tls: Option<&RedisTlsOptions>) -> Result<ClientConfig, CatalogError> {
    const ROOTS: CatalogError = CatalogError::InvalidInput("Redis TLS root certificate PEM");
    const IDENTITY: CatalogError = CatalogError::InvalidInput("Redis TLS client identity PEM");
    let mut roots = RootCertStore::empty();
    match tls.and_then(|options| options.root_cert_pem.as_deref()) {
        Some(pem) => {
            if pem.is_empty() || pem.len() > super::MAX_REDIS_TLS_PEM_BYTES {
                return Err(CatalogError::InvalidInput(
                    "Redis TLS root certificate PEM must be 1..=1048576 bytes",
                ));
            }
            for certificate in CertificateDer::pem_slice_iter(pem) {
                roots
                    .add(certificate.map_err(|_| ROOTS)?)
                    .map_err(|_| ROOTS)?;
            }
        }
        None => roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| CatalogError::InvalidInput("Redis TLS versions"))?
        .with_root_certificates(roots);
    let Some(options) = tls else {
        return Ok(config.with_no_client_auth());
    };
    let Some(certificate) = options.client_cert_pem.as_deref() else {
        if options.client_key_pem.is_some() {
            return Err(CatalogError::InvalidInput(
                "Redis TLS client certificate and key must be supplied together",
            ));
        }
        return Ok(config.with_no_client_auth());
    };
    let Some(key) = options.client_key_pem.as_deref() else {
        return Err(CatalogError::InvalidInput(
            "Redis TLS client certificate and key must be supplied together",
        ));
    };
    if certificate.is_empty() || certificate.len() > super::MAX_REDIS_TLS_PEM_BYTES {
        return Err(CatalogError::InvalidInput(
            "Redis TLS client certificate PEM must be 1..=1048576 bytes",
        ));
    }
    if key.is_empty() || key.len() > super::MAX_REDIS_TLS_PEM_BYTES {
        return Err(CatalogError::InvalidInput(
            "Redis TLS client key PEM must be 1..=1048576 bytes",
        ));
    }
    let chain = CertificateDer::pem_slice_iter(certificate)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| IDENTITY)?;
    let key = PrivateKeyDer::from_pem_slice(key).map_err(|_| IDENTITY)?;
    config
        .with_client_auth_cert(chain, key)
        .map_err(|_| IDENTITY)
}

pub(super) struct RunId;

impl Verify for RunId {
    type Identity = String;

    async fn verify(&self, connection: &mut Fresh<'_>) -> Result<String, Error> {
        let ping = connection.run(Request::new("PING")).await?;
        if !matches!(ping.value(), Value::Status(b"PONG")) {
            return Err(Error::refused("invalid PING reply"));
        }
        let info = connection.run(Request::new("INFO").arg("server")).await?;
        let text = match info.value() {
            Value::Bulk(text) => std::str::from_utf8(text).ok(),
            _ => None,
        };
        text.and_then(|text| super::parse_redis_run_id(text).ok())
            .ok_or(Error::refused("no run id in INFO"))
    }
}

impl<D: Dial> Opens for Factory<RunId, D> {
    fn open(&self) -> Opening<'_> {
        Box::pin(async move {
            let checks = REDIS_OPERATION_TIMEOUT * 2;
            let deadline = Instant::now() + REDIS_CONNECT_TIMEOUT + checks;
            let verified = self
                .connect_with_verification_budget(deadline, checks)
                .await
                .map_err(|error| stage(&error))?;
            let (shared, run_id) = verified.share(SharedConfig {
                silence: REDIS_OPERATION_TIMEOUT,
                ..SharedConfig::default()
            });
            Ok((BatchedConnection::new(shared), run_id))
        })
    }
}

pub(super) fn connect_config() -> ConnectConfig {
    ConnectConfig {
        budget: REDIS_CONNECT_TIMEOUT,
        step: REDIS_OPERATION_TIMEOUT,
        ..ConnectConfig::default()
    }
}

pub(super) fn stage(error: &Error) -> CatalogConnectionError {
    let invalid_ping = matches!(error.stage(), Stage::Verify(_))
        && error.kind() == &Kind::Refused("invalid PING reply");
    let stage = match error.stage() {
        Stage::Verify(0) => CatalogConnectionStage::Ping,
        Stage::Verify(_) if invalid_ping => CatalogConnectionStage::Ping,
        Stage::Verify(_) => CatalogConnectionStage::PrimaryIdentity,
        _ => CatalogConnectionStage::ConnectionEstablishment,
    };
    let missing_run_id = matches!(error.stage(), Stage::Verify(_))
        && error.kind() == &Kind::Refused("no run id in INFO");
    let source = if missing_run_id {
        CatalogError::InvalidInput("Redis server run id")
    } else {
        CatalogError::from(error.clone())
    };
    let failed = CatalogConnectionError::new(stage, source);
    let failure = if missing_run_id
        || (matches!(error.stage(), Stage::Verify(_))
            && error.kind() == &Kind::Refused("invalid PING reply"))
    {
        CatalogConnectionFailure::InvalidReply
    } else {
        CatalogConnectionFailure::classify_transport(error)
    };
    let failed = failed.with_failure(failure);
    if error.kind() == &Kind::Tls(TlsFailure::Certificate) {
        failed.with_failure(CatalogConnectionFailure::TlsCertificate)
    } else if error.kind() == &Kind::Tls(TlsFailure::Alert) {
        failed.with_failure(CatalogConnectionFailure::TlsAlert)
    } else if error.kind() == &Kind::Tls(TlsFailure::Other) {
        failed.with_failure(CatalogConnectionFailure::Tls)
    } else {
        failed
    }
}

#[cfg(test)]
impl Connector {
    pub(super) fn over(dial: impl Dial + 'static) -> Self {
        let factory = Arc::new(Factory::new(
            dial,
            redis_transport::Login::default(),
            RunId,
            connect_config(),
        ));
        let opens: Arc<dyn Opens> = factory;
        Self {
            opens,
            recovery_factory: None,
            recovery: Arc::new(OnceLock::new()),
        }
    }
}
