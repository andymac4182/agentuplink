//! A machine may join before its environment is linked. A later join can
//! replace the association even if the manager issues the same machine ID.

mod ownership;

use serde::{Deserialize, Serialize};
use tunnel_public::store::Record;
use uuid::Uuid;

use super::{Batch, Records, StoreError};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct RunsOn {
    pub machine: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<Uuid>,
}

impl Record for RunsOn {
    const KIND: &'static str = "runs-on-machine";
}

impl RunsOn {
    pub fn join(machine: String) -> Self {
        Self {
            machine,
            generation: Some(Uuid::new_v4()),
        }
    }
}

impl Records {
    /// Include absence in the comparison too. A link cannot silently take
    /// ownership of a join that arrived after it read the association.
    pub(crate) async fn watch_machine(
        &self,
        digest: &str,
        batch: &mut Batch,
    ) -> Result<Option<RunsOn>, StoreError> {
        let key = self.key(RunsOn::KIND, &[digest]);
        let loaded = self.load(&key, RunsOn::KIND).await?;
        batch.unchanged_raw(&key, loaded.raw);
        Ok(loaded.value)
    }

    /// Compare and delete the link's own join in the account transaction.
    /// A legacy link matches only a legacy association for the same machine.
    pub(super) async fn forget_machine(
        &self,
        digest: &str,
        machine: &str,
        generation: Option<Uuid>,
        batch: &mut Batch,
    ) -> Result<bool, StoreError> {
        let key = self.key(RunsOn::KIND, &[digest]);
        let loaded = self.load::<RunsOn>(&key, RunsOn::KIND).await?;
        if loaded.value.is_some_and(|current| {
            ownership::owns(current.machine == machine, generation, current.generation)
        }) {
            batch.unchanged_raw(&key, loaded.raw);
            batch.delete(&key);
            return Ok(true);
        }
        Ok(false)
    }
}

#[cfg(test)]
mod tests;
