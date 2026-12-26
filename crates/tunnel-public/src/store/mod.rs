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

use std::time::Duration;

use redis::{
    IntoConnectionInfo,
    aio::{ConnectionManager, ConnectionManagerConfig},
};
use serde::{Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};

/// One command must answer within this.
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(2);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Optimistic attempts before a change gives up.
pub const ATTEMPTS: usize = 16;

#[derive(Debug)]
pub enum StoreError {
    /// The namespace or URL cannot be used.
    Config(&'static str),
    Redis(redis::RedisError),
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

impl From<redis::RedisError> for StoreError {
    fn from(error: redis::RedisError) -> Self {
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
    connection: ConnectionManager,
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
fn document_get(key: &str) -> redis::Cmd {
    let mut command = redis::Cmd::with_capacity(2, "GET".len() + key.len());
    command.arg("GET").arg(key);
    command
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
        let server = url.into_connection_info()?;
        let settings = server.tcp_settings().clone().set_nodelay(true);
        let server = server.set_tcp_settings(settings);
        let client = if tls.root_cert_pem.is_some() || tls.client_identity_pem.is_some() {
            if !url.starts_with("rediss://") {
                return Err(StoreError::Config("Redis TLS files need a rediss:// URL"));
            }
            redis::Client::build_with_tls(
                server,
                redis::TlsCertificates {
                    client_tls: tls.client_identity_pem.map(|(client_cert, client_key)| {
                        redis::ClientTlsConfig {
                            client_cert,
                            client_key,
                        }
                    }),
                    root_cert: tls.root_cert_pem,
                },
            )?
        } else {
            redis::Client::open(server)?
        };
        let config = ConnectionManagerConfig::new()
            .set_response_timeout(Some(RESPONSE_TIMEOUT))
            .set_connection_timeout(Some(CONNECT_TIMEOUT));
        Ok(Self {
            connection: ConnectionManager::new_with_config(client, config).await?,
            // The braces keep every key of a namespace in one cluster slot,
            // which the scripts need.
            prefix: format!("{{public:{namespace}}}:"),
            namespace: format!("public:{namespace}"),
        })
    }

    /// Whether Redis answers.
    pub async fn ping(&self) -> Result<(), StoreError> {
        let _: String = self.query(&redis::cmd("PING")).await?;
        Ok(())
    }

    pub fn key(&self, kind: &str, parts: &[&str]) -> String {
        format!("{}{kind}:{}", self.prefix, digest(parts))
    }

    /// A key with a fixed name.
    pub fn singleton(&self, kind: &str) -> String {
        format!("{}{kind}", self.prefix)
    }

    pub async fn query<T: redis::FromRedisValue>(
        &self,
        command: &redis::Cmd,
    ) -> Result<T, StoreError> {
        Ok(command.query_async(&mut self.connection.clone()).await?)
    }

    pub async fn load<T: DeserializeOwned>(
        &self,
        key: &str,
        what: &'static str,
    ) -> Result<Loaded<T>, StoreError> {
        let raw: Option<String> = self.query(&document_get(key)).await?;
        Loaded::decode(raw, what)
    }

    /// Read two independent documents in one pipeline. As with two calls
    /// to `load`, writers must compare both original texts when committing.
    pub async fn load_pair<A: DeserializeOwned, B: DeserializeOwned>(
        &self,
        first: (&str, &'static str),
        second: (&str, &'static str),
    ) -> Result<(Loaded<A>, Loaded<B>), StoreError> {
        let mut pipeline = redis::Pipeline::with_capacity(2);
        // Keep each GET's error in its slot. Decode the first before
        // inspecting the second, as a later error must not mask it.
        pipeline
            .add_command(document_get(first.0))
            .add_command(document_get(second.0))
            .ignore_errors();
        let (a, b): (redis::Value, redis::Value) = self.query_all(&pipeline).await?;
        let text = |reply: redis::Value| -> redis::RedisResult<Option<String>> {
            redis::from_redis_value(reply.extract_error()?).map_err(Into::into)
        };
        Ok((
            Loaded::decode(text(a)?, first.1)?,
            Loaded::decode(text(b)?, second.1)?,
        ))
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
            let mut pipeline = redis::Pipeline::with_capacity(keys.len());
            for key in keys {
                pipeline.add_command(document_get(key));
            }
            let raw: Vec<Option<String>> = self.query_all(&pipeline).await?;
            for raw in raw {
                let read = raw.map(|raw| serde_json::from_str(&raw));
                found.push(read.transpose().map_err(|_| StoreError::Corrupt(what))?);
            }
        }
        Ok(found)
    }

    /// Several commands at once. Others may run between two of them.
    pub async fn query_all<T: redis::FromRedisValue>(
        &self,
        commands: &redis::Pipeline,
    ) -> Result<T, StoreError> {
        Ok(commands.query_async(&mut self.connection.clone()).await?)
    }

    /// Write a batch.  `false` when a document it was computed from changed;
    /// nothing is written then.
    pub async fn commit(&self, batch: Batch) -> Result<bool, StoreError> {
        batch.run(&mut self.connection.clone()).await
    }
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
        let mut pipeline = redis::Pipeline::with_capacity(keys.len());
        let mut ordinary = redis::pipe();
        for key in keys {
            pipeline.add_command(document_get(key));
            ordinary.get(key);
        }
        assert_eq!(pipeline.cmd_iter().count(), keys.len());
        assert_eq!(
            pipeline.get_packed_pipeline(),
            ordinary.get_packed_pipeline()
        );
    }
}
