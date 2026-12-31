//! Public addresses: names under which a tenant's devices are reached.
//!
//! An address is written before its device has joined and has the device's
//! identifier from the start.  Revoking the device ends its address in the
//! same script, whether or not it ever joined, so there is no state in which
//! one of the two is left.
use super::command;

use std::sync::LazyLock;

use chrono::Utc;
use uuid::Uuid;

use super::{
    CachedReadOnlyScript, LUA_DAY2_PRECONDITIONS, LUA_DECIMAL_HELPERS, RedisCatalog, bound_run_id,
    datetime_micros, day2_reply,
};
use crate::CatalogError;

/// The longest name, which leaves room for more in the same DNS label.
pub const MAX_ADDRESS_NAME: usize = 32;
const MAX_ACCOUNT: usize = 255;
const MAX_ORIGIN_HOST: usize = 253;

/// Who gets through at a public address.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AddressAccess {
    /// The person it belongs to, signed in to the tenant.
    Owner,
    /// Anyone the tenant lets sign in.
    Members,
    /// Anyone.  The service signs people in itself.
    Service,
}

impl AddressAccess {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Members => "members",
            Self::Service => "service",
        }
    }

    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        [Self::Owner, Self::Members, Self::Service]
            .into_iter()
            .find(|access| access.as_str() == text)
    }
}

/// One device's name, where it leads and whose it is.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublicAddress {
    pub tenant_id: Uuid,
    /// The device behind it, and the name of the service on it.
    pub device_id: Uuid,
    /// Lower-case letters, digits and single inner hyphens.  One of a tenant.
    pub name: String,
    /// The account it belongs to, as the tenant's sign-in names it.
    pub account: String,
    /// The loopback address on the device.
    pub origin_host: String,
    pub origin_port: u16,
    pub access: AddressAccess,
    /// Requests to paths that start with this are kept while the device is
    /// away.  Empty for none.
    pub hold: String,
    /// Of the tenant's keys.  An address of earlier ones is not served.
    pub generation: u32,
}

impl PublicAddress {
    /// Whether an address may have this name.
    #[must_use]
    pub fn is_name(name: &str) -> bool {
        is_address_name(name)
    }
}

/// What became of a new address.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AddressAddition {
    Added,
    /// The account has as many as it may.
    Limit,
    /// The tenant has the name already, for this device.
    NameTaken(Uuid),
}

pub(super) fn is_address_name(name: &str) -> bool {
    (1..=MAX_ADDRESS_NAME).contains(&name.len())
        && !name.starts_with('-')
        && !name.ends_with('-')
        // Two hyphens end a name in its DNS label, and `xn--` means another
        // thing there.
        && !name.contains("--")
        && name != "xn"
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

pub(super) fn is_origin(host: &str, port: u16) -> bool {
    port != 0
        && (1..=MAX_ORIGIN_HOST).contains(&host.len())
        && host.bytes().all(|b| b.is_ascii_graphic())
}

pub(super) fn is_account(account: &str) -> bool {
    (1..=MAX_ACCOUNT).contains(&account.len()) && !account.contains(char::is_control)
}

pub(super) fn is_hold(path: &str) -> bool {
    path.is_empty()
        || (path.len() <= 128
            && path.starts_with('/')
            && path
                .bytes()
                .all(|b| b.is_ascii_graphic() && !matches!(b, b'?' | b'#')))
}

const FIELDS: [&str; 7] = [
    "name",
    "account",
    "origin_host",
    "origin_port",
    "access",
    "hold",
    "generation",
];

/// Records asked for in one go. Redis answers others between two of them.
const PAGE: usize = 128;

/// KEYS[1] the name. ARGV[1] what the keys of the tenant's addresses start
/// with, then the [`FIELDS`]. Both are read in one step, so a name that goes
/// to another device meanwhile can't mix the two.
const SCRIPT_ADDRESS_NAMED: &str = r#"
local device = redis.call('GET', KEYS[1])
if not device then return {} end
return {device, unpack(redis.call('HMGET', ARGV[1] .. device, unpack(ARGV, 2)))}
"#;
static ADDRESS_NAMED: LazyLock<CachedReadOnlyScript> =
    LazyLock::new(|| CachedReadOnlyScript::new(SCRIPT_ADDRESS_NAMED));

/// The record of a device's address, `None` if there is none.
fn address_from(
    tenant_id: Uuid,
    device_id: Uuid,
    fields: Vec<Option<String>>,
) -> Result<Option<PublicAddress>, CatalogError> {
    if fields.iter().all(Option::is_none) {
        return Ok(None);
    }
    let read = || {
        let mut fields = fields.into_iter();
        let mut next = || fields.next().flatten();
        Some(PublicAddress {
            tenant_id,
            device_id,
            name: next()?,
            account: next()?,
            origin_host: next()?,
            origin_port: next()?.parse().ok()?,
            access: AddressAccess::parse(&next()?)?,
            hold: next()?,
            generation: next()?.parse().ok()?,
        })
    };
    read()
        .map(Some)
        .ok_or_else(|| CatalogError::Serialization("invalid public address record".into()))
}

/// KEYS[5] tenant, [6] device, [7] address, [8] name, [9] addresses index.
/// ARGV[3] tenant, [4] device, [5..11] as [`FIELDS`], [12] now, [13] how many
/// the account may have, [14] what the keys of the tenant's addresses start
/// with.  An address comes before its device, so that whoever asks for one
/// cannot name a device that is there.
const SCRIPT_ADD_ADDRESS_BODY: &str = r#"
if h(KEYS[5], 'active') ~= '1' then return {'tenant'} end
local taken = redis.call('GET', KEYS[8])
if taken then return {'name_exists', taken} end
if redis.call('EXISTS', KEYS[7]) == 1 then return {'address_exists'} end
if redis.call('EXISTS', KEYS[6]) == 1 then return {'device_exists'} end
local has = 0
for _, device in ipairs(redis.call('SMEMBERS', KEYS[9])) do
  if redis.call('HGET', ARGV[14] .. device, 'account') == ARGV[6] then has = has + 1 end
end
if has >= tonumber(ARGV[13]) then return {'limit'} end
redis.call('HSET', KEYS[7], 'tenant_id', ARGV[3], 'device_id', ARGV[4],
  'name', ARGV[5], 'account', ARGV[6], 'origin_host', ARGV[7], 'origin_port', ARGV[8],
  'access', ARGV[9], 'hold', ARGV[10], 'generation', ARGV[11], 'created_at_us', ARGV[12])
redis.call('SET', KEYS[8], ARGV[4])
redis.call('SADD', KEYS[9], ARGV[4])
commit_generation(KEYS[4], next_generation, group_index, 'kept')
return {'ok'}
"#;

/// KEYS[5] address.  ARGV[3] origin host, [4] origin port.
const SCRIPT_MOVE_ADDRESS_BODY: &str = r#"
if redis.call('EXISTS', KEYS[5]) == 0 then return {'none'} end
redis.call('HSET', KEYS[5], 'origin_host', ARGV[3], 'origin_port', ARGV[4])
commit_generation(KEYS[4], next_generation, group_index, 'kept')
return {'ok'}
"#;

/// KEYS[5] device, [6] its owner epoch, [7] its owner.  The relay that has the
/// session finds at its next renewal that it is not the owner any more.
const SCRIPT_END_SESSION_BODY: &str = r#"
if redis.call('EXISTS', KEYS[5]) == 0 then return {'ok'} end
local owner_epoch = decimal_increment(redis.call('GET', KEYS[6]) or h(KEYS[5], 'owner_epoch'))
if not owner_epoch then return {'overflow'} end
redis.call('SET', KEYS[6], owner_epoch)
redis.call('DEL', KEYS[7])
return {'ok'}
"#;

impl RedisCatalog {
    pub(super) fn address_key(&self, tenant: Uuid, device: Uuid) -> String {
        format!("{}{device}", self.address_prefix(tenant))
    }

    /// What the key of each of a tenant's addresses starts with.
    fn address_prefix(&self, tenant: Uuid) -> String {
        format!("{}address:{tenant}:", self.prefix)
    }

    /// What the key of each of a tenant's names starts with.
    pub(super) fn address_names(&self, tenant: Uuid) -> String {
        format!("{}idx:address:{tenant}:", self.prefix)
    }

    pub(super) fn addresses_index(&self, tenant: Uuid) -> String {
        format!("{}idx:addresses:{tenant}", self.prefix)
    }

    /// Reserve a name for a device that is going to join.  `most` is how many
    /// its account may have.
    ///
    /// # Errors
    /// A record that cannot be stored, a device that is known or has an
    /// address already, or Redis.
    pub async fn add_public_address(
        &self,
        address: &PublicAddress,
        most: u32,
    ) -> Result<AddressAddition, CatalogError> {
        if !is_address_name(&address.name)
            || !is_account(&address.account)
            || !is_origin(&address.origin_host, address.origin_port)
            || !is_hold(&address.hold)
        {
            return Err(CatalogError::InvalidInput("public address"));
        }
        let (tenant, device) = (address.tenant_id, address.device_id);
        let reply: Vec<String> = self
            .eval_durable_write(
                &format!("{LUA_DECIMAL_HELPERS}{LUA_DAY2_PRECONDITIONS}{SCRIPT_ADD_ADDRESS_BODY}"),
                &[
                    self.fixture_seed_guard_key(),
                    self.active_incarnation_key(),
                    self.redis_run_id_key(),
                    self.catalog_generation_key(),
                    self.tenant_key(tenant),
                    self.device_key(tenant, device),
                    self.address_key(tenant, device),
                    self.address_names(tenant) + &address.name,
                    self.addresses_index(tenant),
                ],
                &[
                    self.configured_incarnation()?.to_owned(),
                    bound_run_id().to_owned(),
                    tenant.to_string(),
                    device.to_string(),
                    address.name.clone(),
                    address.account.clone(),
                    address.origin_host.clone(),
                    address.origin_port.to_string(),
                    address.access.as_str().to_owned(),
                    address.hold.clone(),
                    address.generation.to_string(),
                    datetime_micros(Utc::now())?.to_string(),
                    most.to_string(),
                    self.address_prefix(tenant),
                ],
            )
            .await?;
        match (reply.first().map(String::as_str), reply.get(1)) {
            (Some("name_exists"), Some(device)) => device
                .parse()
                .map(AddressAddition::NameTaken)
                .map_err(|_| CatalogError::Serialization("invalid address name record".into())),
            (Some("limit"), _) => Ok(AddressAddition::Limit),
            (Some("address_exists"), _) => {
                Err(CatalogError::Conflict("the device has an address already"))
            }
            _ => day2_reply(&reply).map(|()| AddressAddition::Added),
        }
    }

    /// Lead an address to another place on its device.  `false` when there is
    /// none.
    ///
    /// # Errors
    /// An origin that cannot be stored, or Redis.
    pub async fn move_public_address(
        &self,
        tenant: Uuid,
        device: Uuid,
        (host, port): (&str, u16),
    ) -> Result<bool, CatalogError> {
        if !is_origin(host, port) {
            return Err(CatalogError::InvalidInput("public address"));
        }
        let reply: Vec<String> = self
            .eval_durable_write(
                &format!("{LUA_DECIMAL_HELPERS}{LUA_DAY2_PRECONDITIONS}{SCRIPT_MOVE_ADDRESS_BODY}"),
                &[
                    self.fixture_seed_guard_key(),
                    self.active_incarnation_key(),
                    self.redis_run_id_key(),
                    self.catalog_generation_key(),
                    self.address_key(tenant, device),
                ],
                &[
                    self.configured_incarnation()?.to_owned(),
                    bound_run_id().to_owned(),
                    host.to_owned(),
                    port.to_string(),
                ],
            )
            .await?;
        if reply.first().is_some_and(|reply| reply == "none") {
            return Ok(false);
        }
        day2_reply(&reply).map(|()| true)
    }

    /// The address of a device.
    ///
    /// # Errors
    /// A record this version cannot read, or Redis.
    pub async fn public_address(
        &self,
        tenant_id: Uuid,
        device_id: Uuid,
    ) -> Result<Option<PublicAddress>, CatalogError> {
        let mut command = command::command("HMGET");
        command
            .arg(self.address_key(tenant_id, device_id))
            .arg(&FIELDS);
        address_from(
            tenant_id,
            device_id,
            self.shared.connection.query(&command).await?,
        )
    }

    /// Every address of a tenant. One that ends meanwhile may be missing.
    ///
    /// # Errors
    /// As [`Self::public_address`].
    pub async fn public_address_records(
        &self,
        tenant: Uuid,
    ) -> Result<Vec<PublicAddress>, CatalogError> {
        let mut found = Vec::new();
        for devices in self.public_addresses(tenant).await?.chunks(PAGE) {
            let mut pipeline = command::pipeline();
            for device in devices {
                let key = self.address_key(tenant, *device);
                pipeline.cmd("HMGET").arg(key).arg(&FIELDS);
            }
            let records: Vec<Vec<Option<String>>> =
                self.shared.connection.query_pipeline(&pipeline).await?;
            for (device, fields) in devices.iter().zip(records) {
                found.extend(address_from(tenant, *device, fields)?);
            }
        }
        Ok(found)
    }

    /// The address with this name.
    ///
    /// # Errors
    /// As [`Self::public_address`].
    pub async fn public_address_named(
        &self,
        tenant: Uuid,
        name: &str,
    ) -> Result<Option<PublicAddress>, CatalogError> {
        if !is_address_name(name) {
            return Ok(None);
        }
        let mut args = vec![self.address_prefix(tenant)];
        args.extend(FIELDS.map(str::to_owned));
        let keys = [self.address_names(tenant) + name];
        let reply = self
            .shared
            .connection
            .query_evalsha(&ADDRESS_NAMED, &keys, &args);
        let mut reply: Vec<Option<String>> = reply.await?;
        if reply.is_empty() {
            return Ok(None);
        }
        let device = reply.remove(0).and_then(|device| device.parse().ok());
        let device = device
            .ok_or_else(|| CatalogError::Serialization("invalid address name record".into()))?;
        Ok(address_from(tenant, device, reply)?.filter(|address| address.name == name))
    }

    /// The devices that have an address in a tenant.
    ///
    /// # Errors
    /// Redis.
    pub async fn public_addresses(&self, tenant: Uuid) -> Result<Vec<Uuid>, CatalogError> {
        let mut command = command::command("SMEMBERS");
        command.arg(self.addresses_index(tenant));
        let devices: Vec<String> = self.shared.connection.query(&command).await?;
        devices
            .iter()
            .map(|device| {
                device
                    .parse()
                    .map_err(|_| CatalogError::Serialization("invalid address index".into()))
            })
            .collect()
    }

    /// The fingerprints of the keys a device has joined with, the one that
    /// counts last.  Empty for a device that never joined.
    ///
    /// # Errors
    /// Redis, or a record this version cannot read.
    pub async fn device_keys(
        &self,
        tenant: Uuid,
        device: Uuid,
    ) -> Result<Vec<String>, CatalogError> {
        let mut command = command::command("SMEMBERS");
        command.arg(self.credentials_index(tenant, device));
        let credentials: Vec<String> = self.shared.connection.query(&command).await?;
        let mut keys = Vec::with_capacity(credentials.len());
        for credential in credentials {
            let invalid = || CatalogError::Serialization("invalid credential record".into());
            let credential = credential.parse().map_err(|_| invalid())?;
            let mut command = command::command("HMGET");
            command
                .arg(self.credential_key(tenant, device, credential))
                .arg("spki_fingerprint")
                .arg("active")
                .arg("revoked_at_us");
            let (fingerprint, active, revoked): (Option<String>, Option<String>, Option<String>) =
                self.shared.connection.query(&command).await?;
            let fingerprint = fingerprint.ok_or_else(invalid)?;
            let revoked: u64 = revoked.unwrap_or_default().parse().unwrap_or(0);
            keys.push((active.as_deref() == Some("1"), revoked, fingerprint));
        }
        keys.sort_unstable();
        Ok(keys.into_iter().map(|(.., key)| key).collect())
    }

    /// End the session a device has, within the time a relay takes to renew
    /// it.  The device stays, and may open another one at once.
    ///
    /// # Errors
    /// Redis.
    pub async fn end_session(&self, tenant: Uuid, device: Uuid) -> Result<(), CatalogError> {
        let incarnation = self.configured_incarnation()?;
        let reply: Vec<String> = self
            .eval_durable_write(
                &format!("{LUA_DECIMAL_HELPERS}{LUA_DAY2_PRECONDITIONS}{SCRIPT_END_SESSION_BODY}"),
                &[
                    self.fixture_seed_guard_key(),
                    self.active_incarnation_key(),
                    self.redis_run_id_key(),
                    self.catalog_generation_key(),
                    self.device_key(tenant, device),
                    self.owner_epoch_key(tenant, device),
                    self.owner_key(incarnation, tenant, device),
                ],
                &[incarnation.to_owned(), bound_run_id().to_owned()],
            )
            .await?;
        day2_reply(&reply)
    }
}
