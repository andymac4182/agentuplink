//! The records of many connected devices in one read (M6-C906).
//!
//! After a silence of Redis a relay has to confirm every session that it held
//! through it, and soon: their leases go on running. One script reads up to
//! [`MAX_DEVICE_STANDINGS`] of them, with the sources, decoders and clocks of
//! the two reads of one device. All of these go over one lane, so that the
//! answer to the first says that the way is open for the others too.

use super::{
    AuthorityLane, CachedReadOnlyScript, CatalogError, LazyLock, MAX_AUTHORITY_CALLER_LAG_US,
    MAX_AUTHORITY_CLOCK_SKEW_US, RedisCatalog, SCRIPT_CURRENT_OWNER, SCRIPT_RESOLVE_DEVICE,
    bound_run_id, datetime_micros, parse_identity_reply, parse_owner_reply, valid_fingerprint,
};
use crate::{DeviceQuery, DeviceStanding, MAX_DEVICE_STANDINGS};
use chrono::{DateTime, Utc};

/// KEYS begin with the incarnation and the Redis run, and three follow for
/// each device: its fingerprint index, its owner and its record. An error in
/// one row is that device's alone.
pub(super) static SOURCE: LazyLock<String> = LazyLock::new(|| {
    [
        "local function resolve(KEYS, ARGV)\n",
        SCRIPT_RESOLVE_DEVICE,
        "end\nlocal function owner(KEYS, ARGV)\n",
        SCRIPT_CURRENT_OWNER,
        r#"
end
local result = {}
for i = 3, #KEYS, 3 do
  local known, device = pcall(resolve, {KEYS[i]}, {'', ARGV[3], ARGV[4], ARGV[5], ARGV[6]})
  local owned, claim = pcall(owner, {KEYS[i+1], KEYS[i+2], KEYS[1], KEYS[2]}, {ARGV[1], ARGV[2]})
  result[#result+1] = {known and device or {'error'}, owned and claim or {'error'}}
end
return result
"#,
    ]
    .concat()
});
pub(super) static SCRIPT: LazyLock<CachedReadOnlyScript> =
    LazyLock::new(|| CachedReadOnlyScript::new(&SOURCE));

impl RedisCatalog {
    /// One device, as [`Self::read_device_standings`] reads many.
    pub(super) async fn read_device_standing(
        &self,
        device: &DeviceQuery,
        at: DateTime<Utc>,
    ) -> Result<DeviceStanding, CatalogError> {
        let lane = self.maintenance_lane();
        let read = self.read_standings_on(lane, std::slice::from_ref(device), at);
        read.await?
            .pop()
            .ok_or_else(|| CatalogError::Serialization("invalid Redis standings reply".into()))?
    }

    pub(super) async fn read_device_standings(
        &self,
        devices: &[DeviceQuery],
        at: DateTime<Utc>,
    ) -> Result<Vec<Result<DeviceStanding, CatalogError>>, CatalogError> {
        self.read_standings_on(&self.shared.maintenance_connections[0], devices, at)
            .await
    }

    async fn read_standings_on(
        &self,
        lane: &AuthorityLane,
        devices: &[DeviceQuery],
        at: DateTime<Utc>,
    ) -> Result<Vec<Result<DeviceStanding, CatalogError>>, CatalogError> {
        if devices.len() > MAX_DEVICE_STANDINGS
            || !devices
                .iter()
                .all(|device| valid_fingerprint(&device.spki_fingerprint))
        {
            return Err(CatalogError::InvalidInput("devices to read"));
        }
        if devices.is_empty() {
            return Ok(Vec::new());
        }
        let incarnation = self.configured_incarnation()?;
        let mut keys = Vec::with_capacity(2 + 3 * devices.len());
        keys.extend([self.active_incarnation_key(), self.redis_run_id_key()]);
        for device in devices {
            let (tenant, id) = (device.tenant_id, device.device_id);
            keys.extend([
                self.fingerprint_index(&device.spki_fingerprint),
                self.owner_key(incarnation, tenant, id),
                self.device_key(tenant, id),
            ]);
        }
        let args = [
            incarnation.to_owned(),
            bound_run_id().to_owned(),
            datetime_micros(at)?.to_string(),
            self.prefix.to_string(),
            MAX_AUTHORITY_CLOCK_SKEW_US.to_string(),
            MAX_AUTHORITY_CALLER_LAG_US.to_string(),
        ];
        let rows: Vec<(Vec<String>, Vec<String>)> =
            lane.query_evalsha(&SCRIPT, &keys, &args).await?;
        if rows.len() != devices.len() {
            return Err(CatalogError::Serialization(
                "invalid Redis standings reply".into(),
            ));
        }
        let standing = |(device, (identity, owner)): (&DeviceQuery, (Vec<String>, Vec<String>))| {
            Ok(DeviceStanding {
                identity: parse_identity_reply(&identity)?,
                owner: parse_owner_reply(&owner, incarnation, device.tenant_id, device.device_id)?,
            })
        };
        Ok(devices.iter().zip(rows).map(standing).collect())
    }
}
