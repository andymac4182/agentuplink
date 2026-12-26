use std::collections::HashMap;

use crate::contract::{
    activity::MAX_TTL_HOURS,
    time::parse_iso,
    wire::{AgentActivityState, DevicePreferences, DeviceRegistration, Platform},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::{Batch, EnvironmentIdentity, Records, StoreError, encode};

const ACTIVITY_SECONDS: i64 = (MAX_TTL_HOURS + 1) * 60 * 60;
/// Threads kept per environment before old ones are dropped on write.
const MAX_THREADS: usize = 256;

/// A registered phone.  Push tokens are not kept.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Device {
    pub device_id: String,
    pub label: String,
    pub platform: Platform,
    pub ios_major_version: Option<u32>,
    pub android_api_level: Option<u32>,
    pub app_version: Option<String>,
    pub preferences: DevicePreferences,
    pub updated_at: DateTime<Utc>,
}

/// The threads of one environment.
fn threads(
    fields: HashMap<String, String>,
) -> Result<Vec<(String, AgentActivityState)>, StoreError> {
    fields
        .into_iter()
        .map(|(thread, state)| {
            serde_json::from_str(&state)
                .map(|state| (thread, state))
                .map_err(|_| StoreError::Corrupt("activity"))
        })
        .collect()
}

impl Records {
    pub(crate) fn activity_key(&self, identity_digest: &str) -> String {
        self.key("activity", &[identity_digest])
    }

    /// Store one thread's state, or remove it for `None`.  `false` when the
    /// proof was already used; nothing is written then.
    #[allow(clippy::too_many_arguments)]
    pub async fn publish_activity(
        &self,
        identity: EnvironmentIdentity<'_>,
        thread_id: &str,
        state: Option<&AgentActivityState>,
        jti: &str,
        proof_expires_at: i64,
        now: DateTime<Utc>,
    ) -> Result<bool, StoreError> {
        let digest = identity.digest();
        let key = self.activity_key(&digest);
        let mut batch = Batch::default();
        self.consume_in(
            &mut batch,
            &format!("activity:{digest}"),
            jti,
            proof_expires_at,
            now.timestamp(),
        );
        match state {
            Some(state) => batch.set_field(&key, thread_id, &encode(state)?),
            None => batch.delete_field(&key, thread_id),
        }
        batch.expire(&key, ACTIVITY_SECONDS);
        if !self.commit(batch).await? {
            return Ok(false);
        }
        let threads: usize = self.query(redis::cmd("HLEN").arg(&key)).await?;
        if threads > MAX_THREADS {
            self.drop_old_threads(&key, now).await?;
        }
        Ok(true)
    }

    /// What several environments may show, in one round trip.
    pub async fn activity(
        &self,
        identities: impl IntoIterator<Item = EnvironmentIdentity<'_>>,
    ) -> Result<Vec<AgentActivityState>, StoreError> {
        let mut pipeline = redis::pipe();
        for identity in identities {
            pipeline.hgetall(self.activity_key(&identity.digest()));
        }
        if pipeline.is_empty() {
            return Ok(Vec::new());
        }
        let environments: Vec<HashMap<String, String>> = self.query_all(&pipeline).await?;
        let mut states = Vec::new();
        for fields in environments {
            states.extend(threads(fields)?.into_iter().map(|(_, state)| state));
        }
        Ok(states)
    }

    /// Drop what no screen would show, then the oldest above the limit.
    async fn drop_old_threads(&self, key: &str, now: DateTime<Utc>) -> Result<(), StoreError> {
        let fields = self.query(redis::cmd("HGETALL").arg(key)).await?;
        let mut threads: Vec<_> = threads(fields)?
            .into_iter()
            .map(|(thread, state)| (parse_iso(&state.updated_at), thread))
            .collect();
        threads.sort();
        let excess = threads.len().saturating_sub(MAX_THREADS);
        let oldest_shown = now - chrono::Duration::hours(MAX_TTL_HOURS);
        let mut command = redis::cmd("HDEL");
        command.arg(key);
        for (at, (updated_at, thread)) in threads.iter().enumerate() {
            if at < excess || updated_at.is_none_or(|updated_at| updated_at < oldest_shown) {
                command.arg(thread);
            }
        }
        self.query(&command).await
    }

    fn devices_key(&self, user_id: &str) -> String {
        self.key("devices", &[user_id])
    }

    pub async fn register_device(
        &self,
        user_id: &str,
        device: &DeviceRegistration,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        let record = Device {
            device_id: device.device_id.to_string(),
            label: device.label.to_string(),
            platform: device.platform,
            ios_major_version: device.ios_major_version,
            android_api_level: device.android_api_level,
            app_version: device.app_version.as_ref().map(ToString::to_string),
            preferences: device.preferences.clone(),
            updated_at: now,
        };
        self.query(
            redis::cmd("HSET")
                .arg(self.devices_key(user_id))
                .arg(&record.device_id)
                .arg(encode(&record)?),
        )
        .await
    }

    pub async fn has_device(&self, user_id: &str, device_id: &str) -> Result<bool, StoreError> {
        self.query(
            redis::cmd("HEXISTS")
                .arg(self.devices_key(user_id))
                .arg(device_id),
        )
        .await
    }

    pub async fn unregister_device(
        &self,
        user_id: &str,
        device_id: &str,
    ) -> Result<(), StoreError> {
        self.query(
            redis::cmd("HDEL")
                .arg(self.devices_key(user_id))
                .arg(device_id),
        )
        .await
    }

    /// An account's phones, most recent first.
    pub async fn devices(&self, user_id: &str) -> Result<Vec<Device>, StoreError> {
        let records: Vec<String> = self
            .query(redis::cmd("HVALS").arg(self.devices_key(user_id)))
            .await?;
        let mut devices = records
            .iter()
            .map(|record| serde_json::from_str(record).map_err(|_| StoreError::Corrupt("device")))
            .collect::<Result<Vec<Device>, _>>()?;
        devices.sort_by_key(|device| std::cmp::Reverse(device.updated_at));
        Ok(devices)
    }
}
