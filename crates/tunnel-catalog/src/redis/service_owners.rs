//! An exit group reads visibility, permissions and presence in one bounded
//! script. This uses the same indices, scripts, decoders and
//! clocks as the separate reads. The group index only narrows candidates.
use super::{
    AUTHORIZED_OWNER_SOURCE, AuthenticatedConsumer, CachedReadOnlyScript, CatalogError, DateTime,
    DeviceListFilter, LazyLock, RedisCatalog, SCRIPT_LIST_DEVICES, Utc, bound_run_id,
    parse_authorized_owner, parse_visibility_reply,
};
use crate::{Catalog, ServiceCandidates, ServiceOwnerQuery};
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

// Check at most the 32 members that a group may have inside one Redis command.
// Larger or unfamiliar sets return the complete ordinary listing before
// looking up any owner. One service filter means 8 device + 6 service fields.
// ARGV[1..12] and KEYS[1..2] are exactly the normal visibility read.
// ARGV[13..19] add read start, incarnation, run binding, owner key prefix,
// operation, service type and one exact capability document, or nothing for
// any. ARGV[20] is an optional second document. ARGV[21] optionally narrows
// discovery to a group. No policy decisions depend on Lua parsing the capability JSON.
static SOURCE: LazyLock<String> = LazyLock::new(|| {
    [
        "local function visible(KEYS, ARGV)\n",
        SCRIPT_LIST_DEVICES,
        "end\nlocal function check(KEYS, ARGV)\n",
        AUTHORIZED_OWNER_SOURCE.as_str(),
        r#"
end
local view = {KEYS[1], KEYS[2]}
if ARGV[21] and ARGV[21] ~= '' then
  view[3] = ARGV[1] .. 'idx:exit_node_group:' .. ARGV[2] .. ':' .. ARGV[4] .. ':' .. ARGV[21]
end
local list = visible(view, ARGV)
local result = {{list}}
local count = list[1] == 'ok' and tonumber(list[2]) or 0
if count < 1 or count > 32 then return result end
if #list ~= 2 + count * 14 then return result end
local tenant, service = ARGV[2], ARGV[4]
for i = 3, #list, 14 do
  if list[i] ~= tenant or list[i+7] ~= '1' or list[i+8] ~= service
     or list[i+9] ~= ARGV[18]
     or (ARGV[19] ~= '' and list[i+11] ~= ARGV[19] and list[i+11] ~= ARGV[20]) then return result end
end
local base = ARGV[1]
-- Without capabilities the caller judges the members, so one that cannot be
-- read is only named. Otherwise every member counts, and the read fails.
local any = ARGV[19] == ''
local args = {ARGV[7], ARGV[13], ARGV[10], ARGV[11], ARGV[14], ARGV[15], ARGV[17]}
for i = 3, #list, 14 do
  local device = list[i+1]
  local grant = base .. 'grant:' .. tenant .. ':' .. ARGV[3] .. ':' .. device .. ':' .. service
  local keys = {grant, KEYS[2], KEYS[1], base .. 'device:' .. tenant .. ':' .. device,
    base .. 'service:' .. tenant .. ':' .. device .. ':' .. service,
    ARGV[16] .. device, KEYS[3], KEYS[4]}
  local ok, checked = true, nil
  if any then ok, checked = pcall(check, keys, args) else checked = check(keys, args) end
  if not ok then checked = {{'unreadable'}} end
  table.insert(checked, 1, {device})
  result[#result + 1] = checked
end
return result
"#,
    ]
    .concat()
});
// Resolve the identity first, including the ambiguous-membership check.
// Build the visibility keys only from that live result. ARGV[2] initially
// holds the requested tenant (empty for automatic resolution). ARGV[3]
// is reserved for the resolved principal. The service never picks a tenant.
fn with_identity(source: &str, lookup: &str) -> String {
    [
        "local function resolve(KEYS, ARGV)\n",
        super::SCRIPT_RESOLVE_CONSUMER,
        "end\nlocal function lookup(KEYS, ARGV)\n",
        source,
        r#"
end
local function canonical(id)
  return #id == 36 and string.match(id, '^[0-9a-f%-]+$')
    and string.sub(id,9,9) == '-' and string.sub(id,14,14) == '-'
    and string.sub(id,19,19) == '-' and string.sub(id,24,24) == '-'
    and select(2, string.gsub(id, '%-', '')) == 4
end
local identity = resolve(KEYS, ARGV)
if identity[1] ~= 'ok' then return {{identity}} end
local base, tenant, user = ARGV[1], identity[2], identity[3]
if not canonical(tenant) or not canonical(user) then return {{identity}} end
local tenant_key = base .. 'tenant:' .. tenant
local member = base .. 'membership:' .. tenant .. ':' .. user
local args = {unpack(ARGV)}
args[2], args[3] = tenant, user
"#,
        lookup,
    ]
    .concat()
}

pub(super) static GROUP_SOURCE: LazyLock<String> = LazyLock::new(|| {
    with_identity(
        &SOURCE,
        r#"
args[16] = args[16] .. tenant .. ':'
local result = lookup({tenant_key, member, KEYS[2], KEYS[3]}, args)
table.insert(result, 1, {identity})
return result
"#,
    )
});
pub(super) static GROUP_SCRIPT: LazyLock<CachedReadOnlyScript> =
    LazyLock::new(|| CachedReadOnlyScript::new(&GROUP_SOURCE));

// Preserve the full indexed device read used by visible_device_and_grant.
// Keep its reply intact so both paths share the same Rust decoder.
// With KEYS[2..3] (active incarnation, run binding) and ARGV[18..21] (owner
// key prefix, incarnation, run, operation) it also reads the owner, once the
// grant permits that operation.  Rust decodes and checks the grant again.
pub(super) static DEVICE_SOURCE: LazyLock<String> = LazyLock::new(|| {
    with_identity(
        &[
            super::VISIBLE_GRANT_SOURCE.as_str(),
            "end\nlocal function owner(KEYS, ARGV)\n",
            super::SCRIPT_CURRENT_OWNER,
        ]
        .concat(),
        r#"
local device, service = args[12], args[17]
local route = tenant .. ':' .. device
local keys = {
  base .. 'grant:' .. tenant .. ':' .. user .. ':' .. device .. ':' .. service,
  member, tenant_key, base .. 'device:' .. route,
  base .. 'service:' .. route .. ':' .. service, base .. 'idx:services:' .. route,
}
local found = lookup(keys, args)
if KEYS[3] and found[2][1] == 'ok' then
  local ok, permissions = pcall(cjson.decode, found[2][3])
  if ok and type(permissions) == 'table' and type(permissions.operations) == 'table' then
    for _, operation in ipairs(permissions.operations) do
      if operation == args[21] then
        found[3] = owner({args[18] .. route, base .. 'device:' .. route, KEYS[2], KEYS[3]}, {args[19], args[20]})
        break
      end
    end
  end
end
return {{identity}, found}
"#,
    )
});
pub(super) static DEVICE_SCRIPT: LazyLock<CachedReadOnlyScript> =
    LazyLock::new(|| CachedReadOnlyScript::new(&DEVICE_ONCE_SOURCE));
/// [`DEVICE_SOURCE`] behind a body that reads each key once (M6-C952).
pub(super) static DEVICE_ONCE_SOURCE: LazyLock<String> =
    LazyLock::new(|| super::once::in_front_of(super::once::CONSUMER_DEVICE, &DEVICE_SOURCE));

impl RedisCatalog {
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn read_consumer_device(
        &self,
        issuer: &str,
        subject: &str,
        tenant_id: Option<Uuid>,
        device_id: Uuid,
        service_id: Uuid,
        owner_for: Option<&str>,
        read_started_at: DateTime<Utc>,
    ) -> Result<Option<(AuthenticatedConsumer, Option<crate::ServiceRead>)>, CatalogError> {
        let at = Utc::now();
        let mut args = Vec::with_capacity(21);
        args.extend(self.visibility_filter_args(
            &DeviceListFilter::default(),
            at,
            Some(device_id),
        )?);
        args[1] = tenant_id.map_or_else(String::new, |id| id.to_string());
        args.extend(super::grant_args(read_started_at, at)?);
        args.push(service_id.to_string());
        let mut keys = vec![self.identity_key(issuer, subject)];
        let incarnation = if let Some(operation) = owner_for {
            let incarnation = self.configured_incarnation()?;
            keys.extend([self.active_incarnation_key(), self.redis_run_id_key()]);
            args.extend([
                self.owner_key_prefix(incarnation),
                incarnation.to_owned(),
                bound_run_id().to_owned(),
                operation.to_owned(),
            ]);
            Some(incarnation)
        } else {
            None
        };
        let reply: Vec<Vec<Vec<String>>> = self
            .authorization_lane()
            .query_evalsha(&DEVICE_SCRIPT, &keys, &args)
            .await?;
        let Some((consumer, rows)) = split_identity(&reply, tenant_id)? else {
            return Ok(None);
        };
        let [fields] = rows else {
            return Err(CatalogError::Serialization(
                "invalid Redis consumer service reply".into(),
            ));
        };
        let (fields, owner) = fields.split_at(fields.len().min(2));
        let (device, grant) =
            super::parse_visible_grant(fields, &consumer, device_id, service_id, read_started_at)?;
        let permitted = grant.as_ref().is_some_and(|grant| {
            owner_for.is_some_and(|operation| grant.permissions.allows(operation))
        });
        let owner = match (incarnation, owner) {
            (Some(incarnation), [owner]) if permitted => Some(crate::OwnerRead(
                super::parse_owner_reply(owner, incarnation, consumer.tenant_id, device_id)?,
            )),
            // The listing left out the device or the service of this grant.
            (Some(_), [_]) if grant.is_none() => None,
            (_, []) if !permitted => None,
            _ => {
                return Err(CatalogError::Serialization(
                    "invalid Redis consumer service reply".into(),
                ));
            }
        };
        let result = crate::DeviceService {
            device_id,
            service_id,
            device,
            grant,
            owner,
        };
        Ok(Some((
            consumer,
            Some(crate::ServiceRead::Device(Box::new(result))),
        )))
    }

    pub(super) async fn read_consumer_candidates(
        &self,
        issuer: &str,
        subject: &str,
        tenant_id: Option<Uuid>,
        query: ServiceOwnerQuery<'_>,
        read_started_at: DateTime<Utc>,
    ) -> Result<Option<(AuthenticatedConsumer, Option<crate::ServiceRead>)>, CatalogError> {
        let at = Utc::now();
        if read_started_at > at {
            return Err(CatalogError::InvalidInput("authorization read start"));
        }
        // A custom catalog client can request a different shape. Keep
        // the optimization limited to the two small registration documents
        // used by the relay. The ordinary listing still handles other shapes.
        const MAX_PROFILE_BYTES: usize = 1024;
        let identity_only = async || {
            Ok(self
                .resolve_consumer(issuer, subject, tenant_id)
                .await?
                .map(|consumer| (consumer, None)))
        };
        if self.deployment_incarnation.is_none() || query.capabilities.len() > 2 {
            return identity_only().await;
        }
        let incarnation = self.configured_incarnation()?;
        let mut args = Vec::with_capacity(21);
        args.extend(self.visibility_filter_args(
            &DeviceListFilter {
                service_id: Some(query.service_id),
                ..DeviceListFilter::default()
            },
            at,
            None,
        )?);
        args[1] = tenant_id.map_or_else(String::new, |id| id.to_string());
        args.extend([
            super::datetime_micros(read_started_at)?.to_string(),
            incarnation.to_owned(),
            bound_run_id().to_owned(),
            self.owner_key_prefix(incarnation),
            query.operation.to_owned(),
            query.service_type.to_owned(),
        ]);
        for caps in query.capabilities {
            let encoded = serde_json::to_string(caps)?;
            if encoded.len() > MAX_PROFILE_BYTES {
                return identity_only().await;
            }
            args.push(encoded);
        }
        // Nothing here accepts any capability document.
        args.resize_with(args.len().max(19), String::new);
        if let Some(group) = query.group_id {
            args.resize_with(20, String::new);
            args.push(group.to_string());
        }
        let keys = [
            self.identity_key(issuer, subject),
            self.active_incarnation_key(),
            self.redis_run_id_key(),
        ];
        let reply: Vec<Vec<Vec<String>>> = self
            .authorization_lane()
            .query_evalsha(&GROUP_SCRIPT, &keys, &args)
            .await?;
        let Some((resolved, rows)) = split_identity(&reply, tenant_id)? else {
            return Ok(None);
        };
        let candidates = parse_candidates(rows, &resolved, query, read_started_at, incarnation)?;
        Ok(Some((
            resolved,
            Some(crate::ServiceRead::Group(candidates)),
        )))
    }
}

type ReplyRows = [Vec<Vec<String>>];

fn split_identity(
    reply: &ReplyRows,
    requested: Option<Uuid>,
) -> Result<Option<(AuthenticatedConsumer, &ReplyRows)>, CatalogError> {
    let invalid =
        || CatalogError::Serialization("invalid Redis identity and selection reply".into());
    let (head, rest) = reply.split_first().ok_or_else(invalid)?;
    let [identity] = head.as_slice() else {
        return Err(invalid());
    };
    let Some(consumer) = super::parse_consumer_reply(identity)? else {
        return if rest.is_empty() {
            Ok(None)
        } else {
            Err(invalid())
        };
    };
    if requested.is_some_and(|tenant| tenant != consumer.tenant_id)
        || identity[1] != consumer.tenant_id.to_string()
        || identity[2] != consumer.principal_id.to_string()
    {
        return Err(invalid());
    }
    Ok(Some((consumer, rest)))
}

fn parse_candidates(
    reply: &ReplyRows,
    principal: &AuthenticatedConsumer,
    query: ServiceOwnerQuery<'_>,
    started: DateTime<Utc>,
    incarnation: &str,
) -> Result<ServiceCandidates, CatalogError> {
    let invalid = || CatalogError::Serialization("invalid Redis service candidate reply".into());
    let (head, checks) = reply.split_first().ok_or_else(invalid)?;
    let [listed] = head.as_slice() else {
        return Err(invalid());
    };
    let visible = parse_visibility_reply(listed)?;
    if checks.is_empty() {
        return Ok(ServiceCandidates::listed(visible));
    }
    if checks.len() > crate::MAX_CHECKED_CANDIDATES || checks.len() != visible.len() {
        return Err(invalid());
    }
    let mut authorized = BTreeMap::new();
    let mut seen = BTreeSet::new();
    let mut unreadable = BTreeSet::new();
    let mut text = [0; uuid::fmt::Hyphenated::LENGTH];
    for (device, reply) in visible.iter().zip(checks) {
        let ([id], checked) = reply
            .split_first()
            .map(|(row, rest)| (row.as_slice(), rest))
            .ok_or_else(invalid)?
        else {
            return Err(invalid());
        };
        let [service] = device.services.as_slice() else {
            return Err(invalid());
        };
        if id != device.device_id.hyphenated().encode_lower(&mut text)
            || !seen.insert(device.device_id)
            || !device.lists_service(principal.tenant_id, device.device_id, query.service_id)
            || service.service_type != query.service_type
            || !(query.capabilities.is_empty()
                || query.capabilities.contains(&service.capabilities))
        {
            return Err(invalid());
        }
        let read = parse_authorized_owner(
            checked,
            principal,
            device.device_id,
            query.service_id,
            query.operation,
            started,
            incarnation,
        );
        match read {
            Ok(None) => {}
            Ok(Some(pair)) if pair.0.revision == device.grant_revision => {
                authorized.insert(device.device_id, pair);
            }
            _ if query.capabilities.is_empty() => {
                unreadable.insert(device.device_id);
            }
            Ok(Some(_)) => return Err(invalid()),
            Err(error) => return Err(error),
        }
    }
    Ok(ServiceCandidates {
        visible,
        authorized: Some(authorized),
        unreadable,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selection_rows_require_one_canonical_consumer_in_the_requested_tenant() {
        let tenant = Uuid::new_v4();
        let user = Uuid::new_v4();
        let identity = vec!["ok".to_owned(), tenant.to_string(), user.to_string()];
        let reply = vec![vec![identity.clone()], vec![vec!["none".into()]]];
        let (consumer, rows) = split_identity(&reply, Some(tenant)).unwrap().unwrap();
        assert_eq!(consumer.principal_id, user);
        assert_eq!(rows, &reply[1..]);
        assert!(split_identity(&reply, Some(Uuid::new_v4())).is_err());
        assert!(split_identity(&[], None).is_err());
        assert!(
            split_identity(&[vec![vec!["none".into()]]], None)
                .unwrap()
                .is_none()
        );
        for bad in [
            vec![vec!["ok".to_owned(), tenant.to_string()]],
            vec![vec![
                "ok".into(),
                tenant.simple().to_string(),
                user.to_string(),
            ]],
            vec![vec![
                "ok".into(),
                tenant.to_string(),
                user.simple().to_string(),
            ]],
            vec![vec!["none".into()]],
            vec![vec!["none".into(), tenant.to_string()]],
            vec![vec!["conflict".into()]],
            vec![identity.clone(), identity.clone()],
            Vec::new(),
        ] {
            let malformed = [bad, reply[1].clone()];
            assert!(split_identity(&malformed, None).is_err());
        }
    }

    #[test]
    fn candidate_rows_must_bind_every_owner_to_its_exact_visible_device() {
        let principal = AuthenticatedConsumer {
            tenant_id: Uuid::new_v4(),
            principal_id: Uuid::new_v4(),
        };
        let id = Uuid::new_v4();
        let caps = [serde_json::json!({"operations":["echo:invoke"]})];
        let query = ServiceOwnerQuery {
            group_id: None,
            service_id: Uuid::new_v4(),
            service_type: "echo",
            operation: "echo:invoke",
            capabilities: &caps,
        };
        let mut listed = vec![
            "ok".to_owned(),
            "1".into(),
            principal.tenant_id.to_string(),
            id.to_string(),
            principal.principal_id.to_string(),
            "test".into(),
            "1".into(),
            String::new(),
            "2".into(),
            "1".into(),
            query.service_id.to_string(),
            query.service_type.into(),
            "echo".into(),
            caps[0].to_string(),
            "1".into(),
            "1".into(),
        ];
        let started = Utc::now();
        let parse =
            |r: &[Vec<Vec<String>>]| parse_candidates(r, &principal, query, started, "test");
        let grant = vec![
            "ok".to_owned(),
            "2".into(),
            caps[0].to_string(),
            "{}".into(),
            (started + chrono::Duration::seconds(5))
                .timestamp_micros()
                .to_string(),
        ];
        let check = vec![vec![id.to_string()], grant, vec!["none".to_owned()]];
        let reply = vec![vec![listed.clone()], check.clone()];
        let offline = parse(&reply).unwrap().authorized.unwrap();
        assert_eq!(offline.len(), 1);
        assert!(offline[&id].1.is_none());
        for (row, col, field, value) in [
            (0, 0, 2, Uuid::new_v4().to_string()),
            (0, 0, 8, "3".into()),
            (0, 0, 10, Uuid::new_v4().to_string()),
            (0, 0, 11, "other".into()),
            (0, 0, 13, "{}".into()),
            (1, 0, 0, Uuid::new_v4().to_string()),
            (1, 0, 0, id.simple().to_string()),
            (1, 2, 0, "authority".into()),
        ] {
            let mut invalid = reply.clone();
            invalid[row][col][field] = value;
            assert!(parse(&invalid).is_err());
            // Without capabilities the caller judges the member. Then a grant
            // or an owner that cannot be read only names it, but a row for
            // another device or service still fails the read.
            let any = ServiceOwnerQuery {
                capabilities: &[],
                ..query
            };
            let read = parse_candidates(&invalid, &principal, any, started, "test");
            match (row, col, field) {
                (1, 2, _) | (0, 0, 8) => {
                    let read = read.unwrap();
                    assert_eq!(read.unreadable, BTreeSet::from([id]));
                    assert!(read.authorized.unwrap().is_empty());
                }
                (0, 0, 13) => assert!(read.unwrap().unreadable.is_empty()),
                _ => assert!(read.is_err()),
            }
        }
        assert!(parse(&[]).is_err());
        assert!(parse(&[vec![listed.clone()], vec![]]).is_err());
        assert!(parse(&[vec![listed.clone()], check[..2].to_vec()]).is_err());
        listed[1] = "2".into();
        listed.extend_from_within(2..);
        assert!(parse(&[vec![listed.clone()], check.clone()]).is_err());
        assert!(parse(&[vec![listed], check.clone(), check]).is_err());
    }
}
