use redis_transport::Request;
use serde::{Serialize, de::DeserializeOwned};

use super::{ATTEMPTS, Batch, Store, StoreError, encode};

/// A document of its own, named by an id the caller chose.
///
/// The key holds a digest of the id, so an id may be a secret.
pub trait Record: Serialize + DeserializeOwned {
    /// The part of the key that says what the document is.
    const KIND: &'static str;
}

/// What [`Store::change`] does with a record it was shown.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Change {
    Keep,
    /// Write it back, to live this many seconds.
    Write(i64),
    /// Write it back, to live until it is deleted.
    Store,
    Delete,
}

impl Store {
    fn record_key<R: Record>(&self, id: &str) -> String {
        self.key(R::KIND, &[id])
    }

    /// Write a record, to live this many seconds or until it is deleted.
    pub async fn save<R: Record>(
        &self,
        id: &str,
        record: &R,
        seconds: Option<i64>,
    ) -> Result<(), StoreError> {
        let key = self.record_key::<R>(id);
        let text = encode(record)?;
        let mut batch = Batch::default();
        match seconds {
            Some(seconds) => batch.set_for(&key, &text, seconds),
            None => batch.set(&key, &text),
        }
        self.commit(batch).await.map(drop)
    }

    /// Write a record only if there is none under this id, to live this many
    /// seconds or until it is deleted.
    pub async fn save_new<R: Record>(
        &self,
        id: &str,
        record: &R,
        seconds: Option<i64>,
    ) -> Result<bool, StoreError> {
        let key = self.record_key::<R>(id);
        let text = encode(record)?;
        let mut batch = Batch::default();
        batch.absent(&key);
        match seconds {
            Some(seconds) => batch.set_for(&key, &text, seconds),
            None => batch.set(&key, &text),
        }
        self.commit(batch).await
    }

    pub async fn read<R: Record>(&self, id: &str) -> Result<Option<R>, StoreError> {
        Ok(self.load(&self.record_key::<R>(id), R::KIND).await?.value)
    }

    /// Read a record and remove it.  Of two callers at once, one gets it.
    pub async fn take<R: Record>(&self, id: &str) -> Result<Option<R>, StoreError> {
        let raw: Option<String> = self
            .query(Request::new("GETDEL").arg(self.record_key::<R>(id)))
            .await?;
        raw.map(|raw| serde_json::from_str(&raw).map_err(|_| StoreError::Corrupt(R::KIND)))
            .transpose()
    }

    pub async fn forget<R: Record>(&self, id: &str) -> Result<(), StoreError> {
        self.query(Request::new("DEL").arg(self.record_key::<R>(id)))
            .await
    }

    /// Decide on a record and write the decision only if nobody changed the
    /// record in between.  Returns what `decide` returned with it.
    pub async fn change<R: Record, T>(
        &self,
        id: &str,
        mut decide: impl FnMut(&mut R) -> (Change, T),
    ) -> Result<Option<T>, StoreError> {
        let key = self.record_key::<R>(id);
        for _ in 0..ATTEMPTS {
            let mut loaded = self.load::<R>(&key, R::KIND).await?;
            let Some(record) = loaded.value.as_mut() else {
                return Ok(None);
            };
            let (change, answer) = decide(record);
            let mut batch = Batch::default();
            match change {
                Change::Keep => return Ok(Some(answer)),
                Change::Write(seconds) => {
                    let text = encode(record)?;
                    batch.unchanged(&key, &loaded);
                    batch.set_for(&key, &text, seconds);
                }
                Change::Store => {
                    let text = encode(record)?;
                    batch.unchanged(&key, &loaded);
                    batch.set(&key, &text);
                }
                Change::Delete => {
                    batch.unchanged(&key, &loaded);
                    batch.delete(&key);
                }
            }
            if self.commit(batch).await? {
                return Ok(Some(answer));
            }
        }
        Err(StoreError::Contended)
    }
}
