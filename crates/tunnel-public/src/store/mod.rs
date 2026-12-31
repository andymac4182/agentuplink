//! What tenants keep in Redis beside the catalog (docs/public-services.md).
//!
//! Redis is the only authority; nothing here is cached.  State that must
//! change together is one JSON document, or several changed by one script:
//! [`Store::commit`] writes a [`Batch`] only if every document it was
//! computed from is still what it was.  A caller that loses the race reads
//! again and decides again, so every rule lives in Rust and Lua only
//! compares and writes.
//!
//! [`Directory`] lists the tenants.  Everything else belongs to one tenant
//! and is reached through [`Store::of_tenant`], whose keys are its own.
//!
//! Keys name accounts and records by digest.  No bearer
//! secret is stored: credentials are kept as SHA-256 digests, connector
//! secrets are derived, and signing keys never reach Redis.

mod batch;
mod copy;
mod directory;
mod door;
mod held;
mod limits;
mod managed_device;
mod record;

pub use batch::Batch;
pub use copy::Copied;
pub use directory::{Directory, TenantEntry, TenantState};
pub use held::{HeldRequest, HoldOutcome, MAX_HELD, MAX_HELD_BYTES, MAX_HELD_PER_GROUP, Queued};
pub use managed_device::{EnrollOutcome, EnrolledKey, MAX_MANAGED_DEVICES, ManagedDevice};
pub use record::{Change, Record};

use std::{sync::Arc, time::Duration};

use redis_transport::{
    ConnectConfig, Decode, Endpoint, Error, Factory, Fresh, LeaseConfig, Leases, OpKind, Owner,
    OwnerConfig, PreparedScript, Reply, Request, RetryPolicy, SharedConfig, Stream, Value, Verify,
};
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use serde::{Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use tokio::time::Instant;

/// One command must answer within this.
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(2);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
// A held webhook queue can contain 8 MiB of body data, which expands in storage.
const STORE_QUEUE_BYTES: usize = 16 * 1024 * 1024;
/// Optimistic attempts before a change gives up.
pub const ATTEMPTS: usize = 16;

#[derive(Debug)]
pub enum StoreError {
    /// The namespace or URL cannot be used.
    Config(&'static str),
    Redis(Error),
    /// A stored document this version cannot read.
    Corrupt(&'static str),
    /// Other writers won every attempt.
    Contended,
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Config(reason) => write!(formatter, "store configuration: {reason}"),
            // The kind only: a server reply can repeat part of a command.
            Self::Redis(error) => write!(formatter, "Redis failed: {:?}", error.kind()),
            Self::Corrupt(what) => write!(formatter, "unreadable {what} record"),
            Self::Contended => formatter.write_str("too many concurrent changes"),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<Error> for StoreError {
    fn from(error: Error) -> Self {
        Self::Redis(error)
    }
}

/// TLS material for a private Redis.
#[derive(Clone, Default)]
pub struct StoreTls {
    pub root_cert_pem: Option<Vec<u8>>,
    pub client_identity_pem: Option<(Vec<u8>, Vec<u8>)>,
}

/// A handle to one namespace.  Cloning shares the connection, which
/// reconnects by itself.
#[derive(Clone)]
pub struct Store {
    owner: Owner,
    leases: Leases<Stream, ()>,
    prefix: String,
    /// What every tenant's prefix begins with.  Without the brace that opens
    /// it, so that each tenant is one cluster slot.
    namespace: String,
}

/// A document and the exact text it was read as.
#[derive(Clone, Debug)]
pub struct Loaded<T> {
    pub value: Option<T>,
    pub raw: Option<String>,
}

impl<T: DeserializeOwned> Loaded<T> {
    fn decode(raw: Option<String>, what: &'static str) -> Result<Self, StoreError> {
        let value = raw
            .as_deref()
            .map(|raw| serde_json::from_str(raw).map_err(|_| StoreError::Corrupt(what)))
            .transpose()?;
        Ok(Loaded { value, raw })
    }
}

// Size the command before writing the verb. Document keys include a
// namespace and typically a digest, so they outgrow a verb-only buffer.
fn document_get(key: &str) -> Request {
    Request::new("GET").arg(key)
}

fn client_config(tls: StoreTls) -> Result<ClientConfig, StoreError> {
    const ROOTS: &str = "Redis TLS root certificate PEM";
    const IDENTITY: &str = "Redis TLS client identity PEM";
    const MAX_PEM_BYTES: usize = 1024 * 1024;

    if tls
        .root_cert_pem
        .as_ref()
        .is_some_and(|pem| pem.is_empty() || pem.len() > MAX_PEM_BYTES)
    {
        return Err(StoreError::Config(
            "Redis TLS root certificate PEM must be 1..=1048576 bytes",
        ));
    }
    if tls
        .client_identity_pem
        .as_ref()
        .is_some_and(|(certificate, key)| {
            certificate.is_empty()
                || certificate.len() > MAX_PEM_BYTES
                || key.is_empty()
                || key.len() > MAX_PEM_BYTES
        })
    {
        return Err(StoreError::Config(
            "Redis TLS client identity PEM must be 1..=1048576 bytes",
        ));
    }

    let mut roots = RootCertStore::empty();
    match tls.root_cert_pem.as_deref() {
        Some(pem) => {
            let certificates = CertificateDer::pem_slice_iter(pem)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| StoreError::Config(ROOTS))?;
            if certificates.is_empty() {
                return Err(StoreError::Config(ROOTS));
            }
            for certificate in certificates {
                roots
                    .add(certificate)
                    .map_err(|_| StoreError::Config(ROOTS))?;
            }
        }
        None => {
            for certificate in webpki_root_certs::TLS_SERVER_ROOT_CERTS {
                roots
                    .add(certificate.clone())
                    .map_err(|_| StoreError::Config(ROOTS))?;
            }
        }
    }

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| StoreError::Config("Redis TLS protocol versions"))?
        .with_root_certificates(roots);
    match tls.client_identity_pem {
        Some((certificate, key)) => {
            let chain = CertificateDer::pem_slice_iter(&certificate)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| StoreError::Config(IDENTITY))?;
            if chain.is_empty() {
                return Err(StoreError::Config(IDENTITY));
            }
            let key =
                PrivateKeyDer::from_pem_slice(&key).map_err(|_| StoreError::Config(IDENTITY))?;
            config
                .with_client_auth_cert(chain, key)
                .map_err(|_| StoreError::Config(IDENTITY))
        }
        None => Ok(config.with_no_client_auth()),
    }
}

impl Store {
    pub async fn connect(url: &str, namespace: &str, tls: StoreTls) -> Result<Self, StoreError> {
        if namespace.is_empty()
            || namespace.len() > 96
            || !namespace
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(StoreError::Config(
                "a namespace is 1 to 96 letters, digits, '.', '_' or '-'",
            ));
        }
        let encrypted = url.starts_with("rediss://");
        let has_tls_material = tls.root_cert_pem.is_some() || tls.client_identity_pem.is_some();
        if has_tls_material && !encrypted {
            return Err(StoreError::Config("Redis TLS files need a rediss:// URL"));
        }
        let tls = if encrypted {
            Some(Arc::new(client_config(tls)?))
        } else {
            None
        };
        let (endpoint, login) = Endpoint::from_url(url, tls)?;
        let factory = Arc::new(Factory::new(
            endpoint,
            login,
            StoreVerify,
            ConnectConfig {
                budget: CONNECT_TIMEOUT,
                step: RESPONSE_TIMEOUT,
                ..ConnectConfig::default()
            },
        ));
        let owner = Owner::new(
            Arc::clone(&factory),
            OwnerConfig {
                waiting: 4096,
                shared: SharedConfig {
                    queue_bytes: STORE_QUEUE_BYTES,
                    silence: RESPONSE_TIMEOUT,
                    ..SharedConfig::default()
                },
                ..OwnerConfig::default()
            },
        );
        let leases = Leases::new(
            factory,
            LeaseConfig {
                connections: 1,
                waiting: 256,
                idle: Duration::from_secs(60),
                ..LeaseConfig::default()
            },
        );
        let store = Self {
            owner,
            leases,
            // The braces keep every key of a namespace in one cluster slot,
            // which the scripts need.
            prefix: format!("{{public:{namespace}}}:"),
            namespace: format!("public:{namespace}"),
        };
        // Keep startup bounded by the Factory's dial budget plus the normal
        // reply window, matching the previous initial manager connection.
        let _: String = store
            .query_read_before(
                Request::new("PING"),
                Instant::now() + CONNECT_TIMEOUT + RESPONSE_TIMEOUT,
            )
            .await?;
        Ok(store)
    }

    /// Whether Redis answers.
    pub async fn ping(&self) -> Result<(), StoreError> {
        let _: String = self.query_read(Request::new("PING")).await?;
        Ok(())
    }

    pub fn key(&self, kind: &str, parts: &[&str]) -> String {
        format!("{}{kind}:{}", self.prefix, digest(parts))
    }

    /// A key with a fixed name.
    pub fn singleton(&self, kind: &str) -> String {
        format!("{}{kind}", self.prefix)
    }

    pub async fn query<T>(&self, request: Request) -> Result<T, StoreError>
    where
        T: for<'a> Decode<'a>,
    {
        let reply = self.query_raw(request).await?;
        T::decode(reply.value()).map_err(StoreError::Redis)
    }

    /// A read that may be retried if its answer is lost.
    pub async fn query_read<T>(&self, request: Request) -> Result<T, StoreError>
    where
        T: for<'a> Decode<'a>,
    {
        self.query_read_before(request, Instant::now() + RESPONSE_TIMEOUT)
            .await
    }

    async fn query_read_before<T>(
        &self,
        request: Request,
        deadline: Instant,
    ) -> Result<T, StoreError>
    where
        T: for<'a> Decode<'a>,
    {
        let reply = self
            .owner
            .run_op(request, OpKind::Read, deadline, RetryPolicy::SafeRead)
            .await
            .map_err(StoreError::Redis)?;
        T::decode(reply.value()).map_err(StoreError::Redis)
    }

    /// Send a command or pipeline once and keep its raw RESP reply.
    pub async fn query_raw(&self, request: Request) -> Result<Reply, StoreError> {
        self.owner
            .run(request, Instant::now() + RESPONSE_TIMEOUT)
            .await
            .map_err(StoreError::Redis)
    }

    /// Send a read and keep its raw RESP reply. A lost answer may be retried.
    pub async fn query_raw_read(&self, request: Request) -> Result<Reply, StoreError> {
        self.owner
            .run_op(
                request,
                OpKind::Read,
                Instant::now() + RESPONSE_TIMEOUT,
                RetryPolicy::SafeRead,
            )
            .await
            .map_err(StoreError::Redis)
    }

    /// Run a pipeline and decode each top-level reply in wire order.
    pub async fn query_all<T>(&self, request: Request) -> Result<Vec<T>, StoreError>
    where
        T: for<'a> Decode<'a>,
    {
        decode_all(self.query_raw(request).await?)
    }

    /// Run a read pipeline and decode each top-level reply in wire order.
    pub async fn query_all_read<T>(&self, request: Request) -> Result<Vec<T>, StoreError>
    where
        T: for<'a> Decode<'a>,
    {
        decode_all(self.query_raw_read(request).await?)
    }

    pub(super) async fn run_script(
        &self,
        script: &PreparedScript,
        keys: &[String],
        arguments: &[String],
    ) -> Result<Reply, StoreError> {
        self.owner
            .script(
                script.as_script(),
                keys,
                arguments,
                Instant::now() + RESPONSE_TIMEOUT,
            )
            .await
            .map_err(StoreError::Redis)
    }

    pub async fn load<T: DeserializeOwned>(
        &self,
        key: &str,
        what: &'static str,
    ) -> Result<Loaded<T>, StoreError> {
        let raw: Option<String> = self.query_read(document_get(key)).await?;
        Loaded::decode(raw, what)
    }

    /// Read two independent documents in one pipeline. As with two calls
    /// to `load`, writers must compare both original texts when committing.
    pub async fn load_pair<A: DeserializeOwned, B: DeserializeOwned>(
        &self,
        first: (&str, &'static str),
        second: (&str, &'static str),
    ) -> Result<(Loaded<A>, Loaded<B>), StoreError> {
        // Keep each GET's error in its slot. Decode the first before
        // inspecting the second, as a later error must not mask it.
        let pipeline = document_get(first.0).and("GET").arg(second.0);
        let reply = self.query_raw_read(pipeline).await?;
        let mut values = reply.values();
        let a = Loaded::decode(Option::<String>::decode(next_value(&mut values)?)?, first.1)?;
        let b = Loaded::decode(
            Option::<String>::decode(next_value(&mut values)?)?,
            second.1,
        )?;
        Ok((a, b))
    }

    /// Several documents, each as [`Self::load`] gives it, in one round trip
    /// for every hundred.
    pub async fn load_all<T: DeserializeOwned>(
        &self,
        keys: &[String],
        what: &'static str,
    ) -> Result<Vec<Option<T>>, StoreError> {
        let mut found = Vec::with_capacity(keys.len());
        for keys in keys.chunks(100) {
            // Not MGET, which takes a key of another type for a missing one.
            let Some((first, rest)) = keys.split_first() else {
                continue;
            };
            let mut pipeline = document_get(first);
            for key in rest {
                pipeline = pipeline.and("GET").arg(key);
            }
            let raw: Vec<Option<String>> = self.query_all_read(pipeline).await?;
            for raw in raw {
                let read = raw.map(|raw| serde_json::from_str(&raw));
                found.push(read.transpose().map_err(|_| StoreError::Corrupt(what))?);
            }
        }
        Ok(found)
    }

    /// Write a batch.  `false` when a document it was computed from changed;
    /// nothing is written then.
    pub async fn commit(&self, batch: Batch) -> Result<bool, StoreError> {
        batch.run(self).await
    }
}

struct StoreVerify;

impl Verify for StoreVerify {
    type Identity = ();

    async fn verify(&self, _: &mut Fresh<'_>) -> Result<Self::Identity, Error> {
        Ok(())
    }
}

fn decode_all<T>(reply: Reply) -> Result<Vec<T>, StoreError>
where
    T: for<'a> Decode<'a>,
{
    let values = reply.values();
    let expected = values.len();
    let mut decoded = Vec::with_capacity(expected);
    for value in values {
        decoded.push(T::decode(value)?);
    }
    if decoded.len() != expected {
        return Err(StoreError::Corrupt("Redis pipeline reply"));
    }
    Ok(decoded)
}

fn next_value<'a>(values: &mut redis_transport::Values<'a>) -> Result<Value<'a>, StoreError> {
    values
        .next()
        .ok_or(StoreError::Corrupt("Redis pipeline reply"))
}

/// Hex SHA-256 over length-prefixed parts, so no two part lists collide.
pub fn digest(parts: &[&str]) -> String {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part.as_bytes());
    }
    hasher
        .finalize()
        .iter()
        .fold(String::with_capacity(64), |mut hex, byte| {
            use std::fmt::Write;
            let _ = write!(hex, "{byte:02x}");
            hex
        })
}

pub fn encode<T: Serialize>(value: &T) -> Result<String, StoreError> {
    serde_json::to_string(value).map_err(|_| StoreError::Corrupt("new"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn document_get_preserves_the_exact_key_and_each_reply_slot() {
        let long = "a".repeat(2048);
        let keys = ["", "a\0b\r\n", "clé", long.as_str(), "clé"];
        for key in keys {
            assert_eq!(document_get(key).place(), redis_transport::Place::Shared);
        }
        let mut pipeline = document_get(keys[0]);
        for key in &keys[1..] {
            pipeline = pipeline.and("GET").arg(key);
        }
        assert_eq!(pipeline.place(), redis_transport::Place::Shared);
    }
}
