//! Operator-only signed membership directory publisher and catalog reader.

use serde::{Deserialize, Serialize};

use super::{
    LUA_DECIMAL_HELPERS, RedisCatalog, RedisClusterConfig, RedisTlsOptions,
    SCRIPT_PUBLISH_MEMBERSHIP_DIRECTORY, SCRIPT_READ_MEMBERSHIP_DIRECTORY, parse_u64_decimal,
};
use crate::{
    CatalogConnectionError, CatalogError, MAX_SIGNED_MEMBERSHIP_RECORDS, SignedMembershipRecord,
    cluster,
};

/// Redis stores one envelope per node in the directory hash.  The version is
/// encoded as a decimal string so Lua comparisons remain exact for the full
/// `u64` range; signed membership bytes remain opaque and are base64-encoded
/// by serde inside this envelope.
#[derive(Clone, Debug, Deserialize, Serialize)]
struct DirectoryMembershipValue {
    version: String,
    bytes: Vec<u8>,
}

#[derive(Deserialize)]
struct MembershipNodeId {
    node_id: String,
}

/// A separately constructed publisher handle for the operator-only signed
/// membership namespace.  Relay/catalog handles expose reads only; deployments
/// should give this connection a Redis ACL limited to `membership:operator:*`.
#[derive(Clone)]
pub struct RedisMembershipPublisher {
    catalog: RedisCatalog,
}

impl std::fmt::Debug for RedisMembershipPublisher {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RedisMembershipPublisher")
            .field("namespace", &self.catalog.namespace)
            .finish_non_exhaustive()
    }
}

impl RedisMembershipPublisher {
    /// The verified Redis authority identity this publisher is bound to. An
    /// operator authority must compare it with its independently approved
    /// durable run before publishing; connecting must never approve a new
    /// Redis authority identity.
    pub fn bound_redis_run_id(&self) -> String {
        self.catalog.bound_redis_run_id()
    }

    /// Connect with the operator's separately authenticated Redis URL.  ACL
    /// enforcement is intentionally delegated to Redis deployment policy; the
    /// catalog code never treats signed bytes as trust anchors.
    pub async fn connect(redis_url: &str, namespace: &str) -> Result<Self, CatalogError> {
        Ok(Self {
            catalog: RedisCatalog::connect(redis_url, namespace).await?,
        })
    }

    /// Connect the operator publisher over verified Redis TLS with explicit
    /// trust and optional client identity. The existing catalog path enforces
    /// rediss://, bounded PING/INFO verification and Redis run identity.
    /// Deployments must supply separate membership-only Redis ACL credentials.
    pub async fn connect_with_tls(
        redis_url: &str,
        namespace: &str,
        tls: RedisTlsOptions,
    ) -> Result<Self, CatalogError> {
        Ok(Self {
            catalog: RedisCatalog::connect_with_tls(redis_url, namespace, tls).await?,
        })
    }

    /// Open an operator-only publisher for one explicit Redis Cluster
    /// partition. Recovery and authority activation remain separate from this
    /// staged connection, as they are for [`RedisCatalog`].
    pub async fn connect_cluster_staged(
        redis_url: &str,
        namespace: &str,
        tls: Option<RedisTlsOptions>,
        cluster: &RedisClusterConfig,
    ) -> Result<Self, CatalogConnectionError> {
        Ok(Self {
            catalog: RedisCatalog::connect_cluster_staged(redis_url, namespace, tls, cluster)
                .await?,
        })
    }

    /// Publish one independently signed relay record into the bounded
    /// operator directory.
    ///
    /// A publish whose reply is lost after it was dispatched returns
    /// [`CatalogError::WriteOutcomeUnknown`], not a definite failure: the
    /// record may have committed (M7-C189).  The directory refuses a second,
    /// different record at the same version as a conflict, so a publisher
    /// that retries must sign a strictly newer version rather than re-sign
    /// the one whose outcome it does not know.
    ///
    /// The node id is an index only; it does not grant trust and is checked
    /// again against the signed bytes by the reader and cluster verifier.
    pub async fn publish_signed_membership_for_node(
        &self,
        node_id: &str,
        record: &SignedMembershipRecord,
    ) -> Result<(), CatalogError> {
        cluster::validate_membership_bytes(&record.bytes)?;
        cluster::validate_identifier(node_id, 128)?;
        if record.version == 0 {
            return Err(CatalogError::InvalidInput("signed membership version"));
        }
        let encoded_node_id = membership_node_id(&record.bytes)?;
        if encoded_node_id != node_id {
            return Err(CatalogError::InvalidInput("signed membership node id"));
        }
        let envelope = DirectoryMembershipValue {
            version: record.version.to_string(),
            bytes: record.bytes.clone(),
        };
        let envelope = serde_json::to_vec(&envelope)?;
        let reply = self
            .catalog
            .eval_membership_publish_directory(node_id, &record.version.to_string(), &envelope)
            .await?;
        match reply.first().map(String::as_str) {
            Some("ok") => Ok(()),
            Some("stale") => Err(CatalogError::Conflict("signed membership version")),
            Some("conflict") => Err(CatalogError::Conflict("signed membership contents")),
            Some("bound") => Err(CatalogError::Conflict("signed membership directory bound")),
            _ => Err(CatalogError::Serialization(
                "invalid Redis membership publish reply".into(),
            )),
        }
    }
}

impl RedisCatalog {
    pub(super) async fn eval_membership_publish_directory(
        &self,
        node_id: &str,
        version: &str,
        envelope: &[u8],
    ) -> Result<Vec<String>, CatalogError> {
        // Not by hash: the publisher's Redis user, as the guide sets it up, may
        // run EVAL and not EVALSHA.
        let directory_key = self.signed_membership_directory_key();
        self.validate_cluster_keys(std::slice::from_ref(&directory_key))?;
        let mut command = redis::cmd("EVAL");
        command
            .arg(format!(
                "{LUA_DECIMAL_HELPERS}{SCRIPT_PUBLISH_MEMBERSHIP_DIRECTORY}"
            ))
            .arg(1_i64)
            .arg(directory_key)
            .arg(node_id)
            .arg(version)
            .arg(envelope)
            .arg(MAX_SIGNED_MEMBERSHIP_RECORDS.to_string())
            .arg(cluster::MEMBERSHIP_TTL_SECONDS.to_string());
        self.connection.query_write(&command).await
    }

    pub(super) async fn read_signed_membership_directory(
        &self,
    ) -> Result<Vec<SignedMembershipRecord>, CatalogError> {
        // The Lua side checks HLEN before HGETALL.  This keeps a malformed or
        // unauthorized directory from turning a catalog read into an
        // unbounded client allocation.
        let reply: Vec<String> = self
            .eval(
                &format!("{LUA_DECIMAL_HELPERS}{SCRIPT_READ_MEMBERSHIP_DIRECTORY}"),
                &[self.signed_membership_directory_key()],
                &[MAX_SIGNED_MEMBERSHIP_RECORDS.to_string()],
            )
            .await?;
        match reply.first().map(String::as_str) {
            Some("ok") => {}
            Some("too_many") => {
                return Err(CatalogError::InvalidInput("signed membership count"));
            }
            _ => {
                return Err(CatalogError::Serialization(
                    "invalid Redis membership directory reply".into(),
                ));
            }
        }
        let payload = &reply[1..];
        if !payload.len().is_multiple_of(2) || payload.len() / 2 > MAX_SIGNED_MEMBERSHIP_RECORDS {
            return Err(CatalogError::Serialization(
                "invalid Redis membership directory shape".into(),
            ));
        }
        let mut records = Vec::with_capacity(payload.len() / 2);
        for pair in payload.as_chunks::<2>().0 {
            let node_id = &pair[0];
            cluster::validate_identifier(node_id, 128)?;
            let envelope: DirectoryMembershipValue = serde_json::from_str(&pair[1])?;
            let version = parse_u64_decimal(&envelope.version)?;
            if version == 0 {
                return Err(CatalogError::Serialization(
                    "invalid Redis membership version".into(),
                ));
            }
            cluster::validate_membership_bytes(&envelope.bytes)?;
            if membership_node_id(&envelope.bytes)? != node_id.as_str() {
                return Err(CatalogError::Serialization(
                    "Redis membership node index mismatch".into(),
                ));
            }
            records.push(SignedMembershipRecord {
                version,
                bytes: envelope.bytes,
            });
        }
        Ok(records)
    }
}

/// Extract only the bounded index field needed to select a directory slot.
/// This does not validate a signature or any other membership field; that
/// remains the cluster trust layer's responsibility.
fn membership_node_id(bytes: &[u8]) -> Result<String, CatalogError> {
    let envelope: MembershipNodeId = serde_json::from_slice(bytes)?;
    cluster::validate_identifier(&envelope.node_id, 128)?;
    Ok(envelope.node_id)
}
