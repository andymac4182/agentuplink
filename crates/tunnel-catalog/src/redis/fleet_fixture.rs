//! Bulk setup only for the throwaway HTTP fleet benchmark. Keep the ordinary
//! catalog mutation scripts and their validation, indexes and generation bumps.

use super::*;
use crate::MembershipRole;

const INVALID_PAGE: CatalogError = CatalogError::InvalidInput("invalid HTTP fleet fixture page");

impl RedisCatalog {
    /// Install one synthetic member and up to sixteen of its exits, each with
    /// one service and one grant to the same caller. Only for a freshly seeded
    /// benchmark namespace. A refusal can leave earlier rows installed. Discard
    /// the disposable Redis instance on *any* error, including lost replies.
    #[doc(hidden)]
    pub async fn add_fleet_fixture_page(
        &self,
        user: &UserRecord,
        identity: &PrincipalIdentity,
        membership: &MembershipRecord,
        rows: &[(FixtureDevice, CredentialRecord, ServiceSpec, GrantSpec)],
    ) -> Result<(), CatalogError> {
        let suffix = self
            .shared
            .namespace
            .strip_prefix("test-http-fleet-")
            .ok_or(INVALID_PAGE)?;
        if suffix.len() != 32
            || !suffix.bytes().all(|b| b.is_ascii_hexdigit())
            || self.configured_incarnation()? != format!("fleet-{suffix}")
            || !(1..=16).contains(&rows.len())
            || membership.role != MembershipRole::Member
        {
            return Err(INVALID_PAGE);
        }
        let mut page = Page {
            keys: Vec::new(),
            args: vec![rows.len().to_string()],
        };
        page.push(self.add_user_call(user, identity, membership)?);
        let now = datetime_micros(Utc::now())?;
        for (i, (device, credential, service, grant)) in rows.iter().enumerate() {
            if device.tenant_id != membership.tenant_id
                || device.owner_user_id != user.user_id
                || service.tenant_id != device.tenant_id
                || service.device_id != device.device_id
                || grant.tenant_id != device.tenant_id
                || grant.device_id != device.device_id
                || grant.service_id != service.service_id
                || grant.principal_id != rows[0].3.principal_id
                || grant.principal_id == user.user_id
                || !grant.active
                || grant.expires_at.is_some()
                || rows[..i].iter().any(|(other, pin, _, _)| {
                    other.device_id == device.device_id
                        || pin.spki_fingerprint == credential.spki_fingerprint
                })
            {
                return Err(INVALID_PAGE);
            }
            page.push(self.add_device_call(device, credential)?);
            page.push(self.add_service_call(service)?);
            page.push(self.upsert_grant_call(grant, now)?);
        }
        if page
            .keys
            .iter()
            .chain(&page.args)
            .map(String::len)
            .sum::<usize>()
            > 512 * 1024
        {
            return Err(INVALID_PAGE);
        }
        let reply: Vec<String> = self
            .eval_durable_write(&PAGE_SCRIPT, &page.keys, &page.args)
            .await?;
        match reply.first().map(String::as_str) {
            Some("grant_exists") => Err(CatalogError::Conflict("fixture grant already exists")),
            Some("none") => Err(CatalogError::NotFound),
            _ => day2_reply(&reply),
        }
    }
}

// Keep keys in KEYS. Prefix each call's arguments with its two counts so the
// optional group index key cannot shift the next call's inputs.
struct Page {
    keys: Vec<String>,
    args: Vec<String>,
}

impl Page {
    fn push(&mut self, (keys, args): (impl Into<Vec<String>>, impl Into<Vec<String>>)) {
        let (keys, args) = (keys.into(), args.into());
        self.args.push(keys.len().to_string());
        self.args.push(args.len().to_string());
        self.keys.extend(keys);
        self.args.extend(args);
    }
}

static PAGE_SCRIPT: LazyLock<String> = LazyLock::new(|| {
    format!(
        "{LUA_DECIMAL_HELPERS}
local function owner(KEYS, ARGV)
{LUA_DAY2_PRECONDITIONS}{SCRIPT_ADD_USER_BODY}
end
local function device(KEYS, ARGV)
{LUA_DAY2_PRECONDITIONS}{SCRIPT_ADD_DEVICE_BODY}
end
local function service(KEYS, ARGV)
{LUA_DAY2_PRECONDITIONS}{SCRIPT_ADD_SERVICE_BODY}
end
local function grant(KEYS, ARGV)
  if redis.call('EXISTS', KEYS[1]) ~= 0 then return {{'grant_exists'}} end
{SCRIPT_UPSERT_GRANT_BODY}
end
{APPLY_PAGE}"
    )
});

const APPLY_PAGE: &str = r#"
if redis.call('GET', KEYS[1]) ~= '1' then return {'unprovisioned'} end
local k, a = 1, 2
local function apply(f)
  local n, m = tonumber(ARGV[a]), tonumber(ARGV[a+1])
  a = a + 2
  local reply = f({unpack(KEYS, k, k+n-1)}, {unpack(ARGV, a, a+m-1)})
  k, a = k+n, a+m
  return reply
end
local reply = apply(owner)
if reply[1] ~= 'ok' then return reply end
local calls = {device, service, grant}
for i=1,tonumber(ARGV[1]) do
  for _,call in ipairs(calls) do
    reply = apply(call)
    if reply[1] ~= 'ok' then return reply end
  end
end
return {'ok'}
"#;
