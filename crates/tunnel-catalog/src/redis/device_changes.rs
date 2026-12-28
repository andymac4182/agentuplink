//! Which known devices changed, for one small read (M6-C900).
//!
//! A relay has to notice within seconds that a device it serves was revoked,
//! or that its key was replaced.  Reading the records of every connected
//! device to find that nothing changed was most of what an idle relay asked
//! of Redis.
//!
//! Every change of the catalog advances its generation, and so does every
//! owner claim.  `coord:device_changes:kept` counts the advances that left
//! every known device as it was.  The generation less that count is the
//! *change number*, and `coord:device_changes` has the device of each step of
//! it, with the number it led to.  The script that makes a change writes both.
//!
//! In doubt the number moves without an entry, and then a reader has to look
//! at every device.  That is what an older relay or tool leaves, which knows
//! nothing of the count, and so do a lapsed count and an entry that was
//! dropped.  Both keys lapse ten minutes after their last write, for the
//! recovery commands of an older release, which refuse keys they don't know.
//! The writers' part is `note_devices` in `LUA_DECIMAL_HELPERS`.

use std::sync::LazyLock;

use uuid::Uuid;

use super::{
    CachedReadOnlyScript, LUA_DAY2_PRECONDITIONS, LUA_DECIMAL_HELPERS, RedisCatalog, bound_run_id,
    day2_reply, parse_u64_decimal,
};
use crate::{CatalogError, DeviceChangeMark, DeviceChanges};

/// Entries in one answer. A reader that is further behind asks again.
const PAGE: usize = 256;

/// KEYS: the incarnation, the Redis run, the generation, the count and the
/// entries. ARGV: the expected incarnation and run, the number the reader
/// knows or nothing, and the length of a page.
const SCRIPT: &str = r#"
if redis.call('GET', KEYS[1]) ~= ARGV[1] then return {'incarnation'} end
if redis.call('GET', KEYS[2]) ~= ARGV[2] then return {'authority'} end
local generation = redis.call('GET', KEYS[3]) or '0'
local kept = redis.call('GET', KEYS[4]) or '0'
local reply = {'ok', ARGV[2], generation, kept}
if ARGV[3] ~= '' and #generation <= 15 and tonumber(generation) - tonumber(kept) > tonumber(ARGV[3]) then
  local entries = redis.call('ZRANGEBYSCORE', KEYS[5], '(' .. ARGV[3], '+inf', 'LIMIT', 0, ARGV[4])
  for i = 1, #entries do reply[#reply + 1] = entries[i] end
end
return reply
"#;
/// After `LUA_DAY2_PRECONDITIONS`: an advance that is not noted.
const SCRIPT_RECHECK_DEVICES_BODY: &str = r#"
commit_generation(KEYS[4], next_generation, group_index)
return {'ok'}
"#;
static READ: LazyLock<CachedReadOnlyScript> = LazyLock::new(|| CachedReadOnlyScript::new(SCRIPT));

fn invalid() -> CatalogError {
    CatalogError::Serialization("invalid Redis device changes".into())
}

/// `<number>:<tenant>:<device>`
pub(super) fn parse_entry(entry: &str) -> Result<(u64, (Uuid, Uuid)), CatalogError> {
    let mut parts = entry.split(':');
    let mut next = || parts.next().ok_or_else(invalid);
    let number = parse_u64_decimal(next()?)?;
    let mut id = || Uuid::parse_str(next()?).map_err(|_| invalid());
    let device = (id()?, id()?);
    if parts.next().is_some() {
        return Err(invalid());
    }
    Ok((number, device))
}

/// The only place that decides whether the entries tell of every step.
fn since(
    after: Option<&DeviceChangeMark>,
    now: DeviceChangeMark,
    entries: &[(u64, (Uuid, Uuid))],
) -> DeviceChanges {
    let any = |mark| DeviceChanges {
        mark,
        devices: None,
        more: false,
    };
    let Some(after) = after.filter(|after| after.redis_run == now.redis_run) else {
        return any(now);
    };
    let Some(missing) = now.number.checked_sub(after.number) else {
        return any(now);
    };
    let page = missing.min(PAGE as u64);
    let steps = entries.iter().map(|(number, _)| *number);
    if !steps.eq((1..=page).map(|step| after.number + step)) {
        return any(now);
    }
    DeviceChanges {
        mark: DeviceChangeMark {
            number: after.number + page,
            ..now
        },
        devices: Some(entries.iter().map(|(_, device)| *device).collect()),
        more: page < missing,
    }
}

impl RedisCatalog {
    fn device_changes_key(&self) -> String {
        format!("{}coord:device_changes", self.prefix)
    }

    /// Have every relay read each device that it serves now, for a record that
    /// something other than this catalog's writers changed.
    pub async fn recheck_devices(&self) -> Result<(), CatalogError> {
        let reply: Vec<String> = self
            .eval_durable_write(
                &format!(
                    "{LUA_DECIMAL_HELPERS}{LUA_DAY2_PRECONDITIONS}{SCRIPT_RECHECK_DEVICES_BODY}"
                ),
                &[
                    self.fixture_seed_guard_key(),
                    self.active_incarnation_key(),
                    self.redis_run_id_key(),
                    self.catalog_generation_key(),
                ],
                &[
                    self.configured_incarnation()?.to_owned(),
                    bound_run_id().to_owned(),
                ],
            )
            .await?;
        day2_reply(&reply)
    }

    pub(super) async fn read_device_changes(
        &self,
        after: Option<&DeviceChangeMark>,
    ) -> Result<Option<DeviceChanges>, CatalogError> {
        let Some(incarnation) = self.deployment_incarnation.clone() else {
            return Ok(None);
        };
        let entries = self.device_changes_key();
        let reply: Vec<String> = self
            .maintenance_lane()
            .query_evalsha(
                &READ,
                &[
                    self.active_incarnation_key(),
                    self.redis_run_id_key(),
                    self.catalog_generation_key(),
                    format!("{entries}:kept"),
                    entries,
                ],
                &[
                    incarnation,
                    bound_run_id().to_owned(),
                    after.map_or_else(String::new, |after| after.number.to_string()),
                    PAGE.to_string(),
                ],
            )
            .await?;
        match reply.as_slice() {
            [status, run, generation, kept, entries @ ..] if status == "ok" => {
                let generation = parse_u64_decimal(generation)?;
                self.lane_group
                    .binding()
                    .saw_generation(run, generation)
                    .await?;
                let number = generation
                    .checked_sub(parse_u64_decimal(kept)?)
                    .ok_or_else(invalid)?;
                let entries = entries
                    .iter()
                    .map(|entry| parse_entry(entry))
                    .collect::<Result<Vec<_>, _>>()?;
                let redis_run = run.clone();
                let now = DeviceChangeMark { redis_run, number };
                Ok(Some(since(after, now, &entries)))
            }
            [status] if status == "incarnation" => {
                Err(CatalogError::Conflict("active deployment incarnation"))
            }
            [status] if status == "authority" => Err(CatalogError::Conflict("Redis authority run")),
            _ => Err(invalid()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mark(redis_run: &str, number: u64) -> DeviceChangeMark {
        DeviceChangeMark {
            redis_run: redis_run.into(),
            number,
        }
    }

    fn steps(numbers: impl IntoIterator<Item = u64>) -> Vec<(u64, (Uuid, Uuid))> {
        let device = |number| (Uuid::from_u128(1), Uuid::from_u128(number));
        numbers
            .into_iter()
            .map(|number| (number, device(number.into())))
            .collect()
    }

    #[test]
    fn an_entry_is_whole_or_refused() {
        let (tenant, device) = (Uuid::from_u128(1), Uuid::from_u128(2));
        assert_eq!(
            parse_entry(&format!("7:{tenant}:{device}")).unwrap(),
            (7, (tenant, device))
        );
        for wrong in [
            String::new(),
            format!("7:{tenant}"),
            format!(":{tenant}:{device}"),
            format!("-7:{tenant}:{device}"),
            format!("7:{tenant}:{device}:"),
            format!("7:{tenant}:x"),
        ] {
            assert!(parse_entry(&wrong).is_err(), "{wrong}");
        }
    }

    #[test]
    fn steps_that_all_have_an_entry_name_their_devices_and_any_gap_means_all() {
        let now = || mark("run", 7);
        let before = mark("run", 4);
        let named = since(Some(&before), now(), &steps(5..=7));
        assert_eq!(named.mark, now());
        assert_eq!(named.devices.unwrap().len(), 3);
        assert!(!named.more);
        assert_eq!(since(Some(&now()), now(), &[]).devices, Some(vec![]));

        for (after, entries) in [
            (None, steps(5..=7)),
            (Some(mark("another", 4)), steps(5..=7)),
            // Redis has less than the reader saw.
            (Some(mark("run", 8)), steps([])),
            // An older writer, a lapsed count, a dropped entry.
            (Some(before.clone()), steps([])),
            (Some(before.clone()), steps([5, 7])),
            (Some(before.clone()), steps(6..=7)),
            (Some(before.clone()), steps(5..=6)),
            (Some(before.clone()), steps(5..=8)),
        ] {
            let any = since(after.as_ref(), now(), &entries);
            assert_eq!((any.devices, any.mark, any.more), (None, now(), false));
        }
    }

    #[test]
    fn a_reader_far_behind_catches_up_page_by_page() {
        let page = PAGE as u64;
        let end = mark("run", 2 * page + 3);
        let mut at = mark("run", 1);
        let mut seen = Vec::new();
        for more in [true, true, false] {
            let entries = steps((at.number + 1..=end.number).take(PAGE));
            let read = since(Some(&at), end.clone(), &entries);
            assert_eq!(read.more, more);
            seen.extend(read.devices.unwrap());
            at = read.mark;
        }
        assert_eq!(at, end);
        let all: Vec<_> = steps(2..=end.number)
            .into_iter()
            .map(|(_, device)| device)
            .collect();
        assert_eq!(seen, all);
    }

    /// What a script that writes does to the devices that were known before.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Writes {
        /// Nothing, and it does not advance the catalog generation.
        Nothing,
        /// Nothing, and it says 'kept' with every advance.
        Kept,
        /// It names the device with every advance.
        Named,
        /// It advances without a note: any device may differ.
        Any,
    }

    /// Every script of this crate that writes.  A new one has to be judged
    /// here: does it change the record or the credential of a device that a
    /// relay may be serving?  What is listed as `Kept` or `Named` has to run in
    /// `redis_device_changes.rs` too, which compares the records themselves.
    const WRITERS: &[(&str, Writes)] = {
        use Writes::{Any, Kept, Named, Nothing};
        &[
            ("SCRIPT_RESERVE_AND_WRITE_SEED", Any),
            ("SCRIPT_SEED_CREDENTIAL", Any),
            ("SCRIPT_RECHECK_DEVICES_BODY", Any),
            ("SCRIPT_UPSERT_GRANT_BODY", Kept),
            ("SCRIPT_REVOKE_GRANT_BODY", Kept),
            ("SCRIPT_CLAIM_OWNER_BODY", Kept),
            // Runs in one script with the next, which commits for both.
            ("SCRIPT_ADD_TENANT_BODY", Nothing),
            ("SCRIPT_ADD_USER_BODY", Kept),
            ("SCRIPT_ADD_DEVICE_BODY", Kept),
            ("SCRIPT_ADD_SERVICE_BODY", Kept),
            ("SCRIPT_REPLACE_SERVICE_CAPABILITIES_BODY", Kept),
            ("SCRIPT_ADD_ADDRESS_BODY", Kept),
            ("SCRIPT_MOVE_ADDRESS_BODY", Kept),
            ("SCRIPT_BEGIN_REBUILD", Kept),
            ("SCRIPT_REVOKE_DEVICE_BODY", Named),
            ("SCRIPT_REVOKE_CREDENTIAL_BODY", Named),
            ("SCRIPT_ADD_CREDENTIAL_BODY", Named),
            ("SCRIPT_REPLACE_DEVICE_KEY_BODY", Named),
            // Another incarnation or Redis run, whose numbers start again.
            ("SCRIPT_ACTIVATE_FIRST_INCARNATION", Nothing),
            ("SCRIPT_ACTIVATE_INCARNATION", Nothing),
            ("SCRIPT_ACTIVATE_RECOVERY", Nothing),
            ("SCRIPT_OPERATOR_REBIND_RUN", Nothing),
            ("SCRIPT_REBIND_RUN", Nothing),
            ("SCRIPT_GROUP_RESTART", Nothing),
            ("SCRIPT_ADVANCE_CONTINUITY", Nothing),
            ("SCRIPT_CLEAR_CONTINUITY", Nothing),
            // Owners, tickets, relays and the group index. A renewal writes
            // when the device was last seen, which no relay checks.
            ("SCRIPT", Nothing),
            ("SCRIPT_RELEASE_OWNER", Nothing),
            // Its relay learns of it when it renews the owner, not from here.
            ("SCRIPT_END_SESSION_BODY", Nothing),
            ("SCRIPT_ESTABLISH_NODE_FENCE", Nothing),
            ("SCRIPT_REFRESH_NODE_FENCE", Nothing),
            ("SCRIPT_CLEAR_NODE_FENCE", Nothing),
            ("SCRIPT_REFRESH_RELAY_BEACON", Nothing),
            ("SCRIPT_CLEAR_RELAY_BEACON", Nothing),
            ("SCRIPT_PUBLISH_RELAY_DEPARTURE", Nothing),
            ("SCRIPT_CLEAR_RELAY_DEPARTURE", Nothing),
            ("SCRIPT_ISSUE_ATTACHMENT_TICKET", Nothing),
            ("SCRIPT_CONSUME_ATTACHMENT_TICKET", Nothing),
            ("SCRIPT_PUBLISH_MEMBERSHIP_DIRECTORY", Nothing),
            ("SCRIPT_DELETE_GROUP_PAGE", Nothing),
            ("SCRIPT_ADD_GROUP_PAGE", Nothing),
            // Reads, with a command that it is given.
            ("SCRIPT_READ_COLLECTION_BOUNDED", Nothing),
            ("SCRIPT_FINISH_REBUILD", Nothing),
        ]
    };

    /// The raw strings of a source file that call a writing command, with the
    /// name of the constant or `None`.
    fn writing_scripts(source: &str) -> Vec<(Option<&str>, &str)> {
        const READS: &[&str] = &[
            "GET",
            "MGET",
            "HGET",
            "HMGET",
            "HGETALL",
            "HLEN",
            "EXISTS",
            "TIME",
            "TTL",
            "PTTL",
            "TYPE",
            "SCAN",
            "SSCAN",
            "HSCAN",
            "ZSCAN",
            "SCARD",
            "SMEMBERS",
            "SISMEMBER",
            "STRLEN",
            "ZCARD",
            "ZSCORE",
            "ZRANGE",
            "ZRANGEBYSCORE",
            "LINDEX",
            "INFO",
            "HSTRLEN",
        ];
        let mut found = Vec::new();
        let mut rest = source;
        while let Some(start) = rest.find("r#\"") {
            let (before, body) = rest.split_at(start);
            let body = &body[3..];
            let end = body.find("\"#").expect("a raw string ends");
            let (body, after) = body.split_at(end);
            let calls = ["redis.call(", "redis.pcall("];
            let mut calls = calls.iter().flat_map(|call| body.split(call).skip(1));
            let writes = body.contains("commit_generation(")
                || calls.any(|call| {
                    let command = call.trim_start().trim_start_matches(['\'', '"']);
                    let command = command.split(['\'', '"']).next().unwrap_or_default();
                    !READS.contains(&command)
                });
            if writes {
                let line = before.rsplit('\n').next().unwrap_or_default();
                let name = line
                    .split_once("const ")
                    .and_then(|(_, rest)| rest.split(':').next());
                found.push((name, body));
            }
            rest = after;
        }
        found
    }

    #[test]
    fn every_script_that_writes_says_what_it_does_to_known_devices() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = vec![root.join("redis.rs")];
        let entries = std::fs::read_dir(root.join("redis")).expect("the Redis modules");
        files.extend(entries.map(|entry| entry.expect("a module").path()));
        let mut seen = Vec::new();
        for file in files {
            // Raw strings of a test are not scripts of the catalog.
            if file.ends_with("fleet_fixture.rs") {
                continue;
            }
            let source = std::fs::read_to_string(&file).expect("read a module");
            for (name, body) in writing_scripts(&source) {
                let name = name.unwrap_or_else(|| panic!("a script without a name in {file:?}"));
                if name == "LUA_DECIMAL_HELPERS" {
                    continue;
                }
                let writes = WRITERS.iter().find(|(known, _)| *known == name);
                let Some((_, writes)) = writes else {
                    panic!("{name} in {file:?} writes: judge it in WRITERS");
                };
                seen.push(name.to_owned());
                let commits: Vec<_> = body.split("commit_generation(").skip(1).collect();
                let notes = |note: &dyn Fn(&str) -> bool| {
                    !commits.is_empty()
                        && commits.iter().all(|call| {
                            let call = call.lines().next().unwrap_or_default();
                            call.split(',').nth(3).is_some_and(|last| note(last.trim()))
                        })
                };
                let holds = match writes {
                    // Whatever ends or replaces an identity writes one of
                    // these fields.
                    Writes::Nothing => {
                        let ends = body.split("redis.call('HSET'").skip(1).any(|call| {
                            let fields = call.split("redis.call").next().unwrap_or_default();
                            let fields = fields.split('\n').next().unwrap_or_default();
                            fields.contains("device_version") || fields.contains("revoked_at_us")
                        });
                        commits.is_empty() && !body.contains("next_generation") && !ends
                    }
                    Writes::Kept => notes(&|last| last == "'kept')"),
                    Writes::Named => notes(&|last| last.starts_with("ARGV[")),
                    Writes::Any => commits.iter().all(|call| {
                        call.lines().next().unwrap_or_default().split(',').count() == 3
                    }),
                };
                assert!(holds, "{name} does not do what WRITERS says: {writes:?}");
                // Group restart expects canonical u64 generations.
                for call in &commits {
                    let value = call.split(',').nth(1).map(str::trim);
                    assert_eq!(value, Some("next_generation"), "{name}");
                }
                for line in body.lines().map(str::trim_start) {
                    let set = ["local next_generation", "next_generation"];
                    if commits.is_empty() || !set.iter().any(|set| line.starts_with(set)) {
                        continue;
                    }
                    let counted = ["= decimal_increment(", "= advance_generation("];
                    assert!(counted.iter().any(|by| line.contains(by)), "{name}: {line}");
                }
            }
        }
        for (name, _) in WRITERS {
            assert!(seen.iter().any(|seen| seen == name), "{name} is gone");
        }
    }
}
