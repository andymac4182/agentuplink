//! Direct commands for acceptance fixtures that inspect or seed Redis state.

use std::{net::SocketAddr, sync::Arc, time::Duration};

use redis_transport::{
    ConnectConfig, Decode, Endpoint, Error, Factory, Fresh, Login, Request, Shared, SharedConfig,
    Value, Verify,
};
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use tokio::time::Instant;

const DEADLINE: Duration = Duration::from_secs(5);

pub struct Client {
    endpoint: Endpoint,
    login: Login,
}

impl Client {
    pub fn open(url: &str) -> Result<Self, Error> {
        let tls = matches!(url.split_once("://"), Some(("rediss" | "valkeys", _))).then(|| {
            let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            Arc::new(
                tls_config()
                    .with_root_certificates(roots)
                    .with_no_client_auth(),
            )
        });
        let (endpoint, login) = Endpoint::from_url(url, tls)?;
        Ok(Self { endpoint, login })
    }

    pub fn with_tls_identity(
        url: &str,
        root: &[u8],
        certificate: &[u8],
        private_key: &[u8],
    ) -> Result<Self, Error> {
        let invalid = |_| Error::refused("invalid fixture TLS identity");
        let mut roots = RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(root) {
            roots
                .add(cert.map_err(|_| Error::refused("invalid fixture TLS root"))?)
                .map_err(|_| Error::refused("invalid fixture TLS root"))?;
        }
        if roots.is_empty() {
            return Err(Error::refused("missing fixture TLS root"));
        }
        let chain = CertificateDer::pem_slice_iter(certificate)
            .collect::<Result<Vec<_>, _>>()
            .map_err(invalid)?;
        let key = PrivateKeyDer::from_pem_slice(private_key).map_err(invalid)?;
        let tls = tls_config()
            .with_root_certificates(roots)
            .with_client_auth_cert(chain, key)
            .map_err(|_| Error::refused("invalid fixture TLS identity"))?;
        let (endpoint, login) = Endpoint::from_url(url, Some(Arc::new(tls)))?;
        Ok(Self { endpoint, login })
    }

    pub fn with_credentials(mut self, user: &str, password: &str) -> Self {
        self.login.user = Some(user.to_owned());
        self.login.password = Some(password.to_owned());
        self
    }

    pub async fn connect(&self) -> Result<Connection, Error> {
        let factory = Factory::new(
            self.endpoint.clone(),
            self.login.clone(),
            Ping,
            ConnectConfig {
                budget: DEADLINE,
                step: DEADLINE,
                ..ConnectConfig::default()
            },
        );
        let connected = factory.connect(Instant::now() + DEADLINE).await?;
        let (shared, ()) = connected.share(SharedConfig {
            silence: DEADLINE,
            ..SharedConfig::default()
        });
        Ok(Connection(shared))
    }
}

fn tls_config() -> rustls::ConfigBuilder<ClientConfig, rustls::WantsVerifier> {
    ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .expect("AWS-LC supports the default TLS protocol versions")
}

struct Ping;

impl Verify for Ping {
    type Identity = ();

    async fn verify(&self, connection: &mut Fresh<'_>) -> Result<(), Error> {
        match connection.run(Request::new("PING")).await?.value() {
            Value::Status(b"PONG") => Ok(()),
            _ => Err(Error::refused("fixture PING did not return PONG")),
        }
    }
}

#[derive(Clone)]
pub struct Connection(Shared);

impl Connection {
    pub async fn query<T: for<'a> Decode<'a>>(&mut self, request: Request) -> Result<T, Error> {
        let reply = self.0.run(request, Instant::now() + DEADLINE).await?;
        T::decode(reply.value())
    }
}

pub fn loopback_upstream(redis_url: &str) -> crate::Result<SocketAddr> {
    use crate::HarnessError;
    Endpoint::from_url(redis_url, None).map_err(|error| HarnessError::InvalidRedisUrl {
        message: error.to_string(),
    })?;
    let url = url::Url::parse(redis_url).map_err(|error| HarnessError::InvalidRedisUrl {
        message: error.to_string(),
    })?;
    let address = match url.host() {
        Some(url::Host::Ipv4(ip)) => SocketAddr::new(ip.into(), url.port().unwrap_or(6379)),
        Some(url::Host::Ipv6(ip)) => SocketAddr::new(ip.into(), url.port().unwrap_or(6379)),
        Some(url::Host::Domain(name)) => SocketAddr::new(
            name.parse().map_err(|_| {
                HarnessError::InvalidInput("Redis fixture requires a loopback IP upstream".into())
            })?,
            url.port().unwrap_or(6379),
        ),
        None => {
            return Err(HarnessError::InvalidInput(
                "Redis fixture requires an upstream host".into(),
            ));
        }
    };
    if !address.ip().is_loopback() {
        return Err(HarnessError::InvalidInput(
            "Redis fixture refuses a non-loopback upstream".into(),
        ));
    }
    Ok(address)
}
