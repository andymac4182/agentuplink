use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{ATTEMPTS, Batch, Store, StoreError, encode};

/// Every tenant of a relay, by label.  One document: an operator changes it
/// now and then, and a relay reads it whole.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct Directory {
    /// Differs after every change.
    pub revision: u64,
    pub tenants: BTreeMap<String, TenantEntry>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct TenantEntry {
    /// Also the tenant in the relay catalog.
    pub id: Uuid,
    pub state: TenantState,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    /// The operator's settings.  They name secrets and hold none.
    pub settings: serde_json::Value,
    /// Differs after someone the tenant itself let in was put out.  Open
    /// connections do not ask again, so relays end them.
    #[serde(default)]
    pub put_out: u64,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TenantState {
    Active,
    Suspended,
    /// Its records are being deleted.  Only removing it again is possible.
    Removing,
}

const DIRECTORY: &str = "tenants";
const REVISION: &str = "tenants-revision";

impl Store {
    /// The same Redis with keys of one tenant's own.  No key of one tenant
    /// can be spelled by another's store.
    #[must_use]
    pub fn of_tenant(&self, tenant: Uuid) -> Self {
        Self {
            connection: self.connection.clone(),
            prefix: format!("{{{}:{}}}:", self.namespace, tenant.simple()),
            namespace: self.namespace.clone(),
        }
    }

    /// Changes whenever the directory does.
    pub async fn directory_revision(&self) -> Result<Option<u64>, StoreError> {
        self.query(redis::cmd("GET").arg(self.singleton(REVISION)))
            .await
    }

    pub async fn directory(&self) -> Result<Directory, StoreError> {
        let loaded = self.load(&self.singleton(DIRECTORY), "tenants").await?;
        Ok(loaded.value.unwrap_or_default())
    }

    /// Change the directory, or leave it when `change` refuses.
    pub async fn change_directory<T, E>(
        &self,
        mut change: impl FnMut(&mut Directory) -> Result<T, E>,
    ) -> Result<Result<T, E>, StoreError> {
        let key = self.singleton(DIRECTORY);
        for _ in 0..ATTEMPTS {
            let loaded = self.load::<Directory>(&key, "tenants").await?;
            let mut directory = loaded.value.clone().unwrap_or_default();
            let answer = match change(&mut directory) {
                Ok(answer) => answer,
                refused => return Ok(refused),
            };
            directory.revision += 1;
            let mut batch = Batch::default();
            batch.unchanged(&key, &loaded);
            batch.set(&key, &encode(&directory)?);
            batch.set(&self.singleton(REVISION), &directory.revision.to_string());
            if self.commit(batch).await? {
                return Ok(Ok(answer));
            }
        }
        Err(StoreError::Contended)
    }

    /// Every tunnel of a store made by [`Self::of_tenant`], and those that
    /// still wait to be revoked.
    pub async fn all_tunnels(&self) -> Result<Vec<Uuid>, StoreError> {
        let prefix = self.singleton("tunnel:");
        let mut tunnels = self.teardowns().await?;
        self.scan(&format!("{prefix}*"), async |keys| {
            tunnels.extend(
                keys.iter()
                    .filter_map(|key| key.strip_prefix(&prefix)?.parse::<Uuid>().ok()),
            );
            Ok(())
        })
        .await?;
        tunnels.sort();
        tunnels.dedup();
        Ok(tunnels)
    }

    /// Delete every key of a store made by [`Self::of_tenant`].
    pub async fn erase(&self) -> Result<(), StoreError> {
        self.scan(&format!("{}*", self.prefix), async |keys| {
            self.query::<u64>(redis::cmd("UNLINK").arg(keys))
                .await
                .map(drop)
        })
        .await
    }

    async fn scan(
        &self,
        pattern: &str,
        mut each: impl AsyncFnMut(Vec<String>) -> Result<(), StoreError>,
    ) -> Result<(), StoreError> {
        let mut cursor = 0_u64;
        loop {
            let (next, keys): (u64, Vec<String>) = self
                .query(
                    redis::cmd("SCAN")
                        .arg(cursor)
                        .arg("MATCH")
                        .arg(pattern)
                        .arg("COUNT")
                        .arg(1000),
                )
                .await?;
            if !keys.is_empty() {
                each(keys).await?;
            }
            if next == 0 {
                return Ok(());
            }
            cursor = next;
        }
    }
}
