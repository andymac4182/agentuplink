//! The digests that a call names its grant by.
//!
//! One call needs the permission digest of its grant three times (its OPEN,
//! the challenge that answers it and the grant that the catalog then returns)
//! and the scope of its origin connections once. They are the same for every
//! call of one caller to one service until the grant changes, so the last
//! ones are kept.
//!
//! This keeps no decision. The caller brings the grant it has just read, and
//! gets the digest of exactly that grant: an entry is used only when each
//! value that goes into the digest is equal.

use super::wire;
use std::collections::BTreeSet;
use std::hash::BuildHasher;
use tunnel_catalog::GrantSnapshot;
use uuid::Uuid;

/// As many calls can be on their way at once and each find its own.
const SLOTS: usize = 1024;

#[derive(Default)]
pub(super) struct GrantDigests {
    seed: foldhash::fast::RandomState,
    /// Empty until the first call.
    slots: Vec<Option<Box<Held>>>,
}

struct Held {
    /// Tenant, principal, device and service.
    ids: [Uuid; 4],
    revision: u64,
    operations: BTreeSet<String>,
    permission: String,
    /// The session and epoch that the scope is for.
    pool: Option<(String, u64, String)>,
}

impl GrantDigests {
    fn held(&mut self, grant: &GrantSnapshot) -> &mut Held {
        let ids = [
            grant.tenant_id,
            grant.principal_id,
            grant.device_id,
            grant.service_id,
        ];
        if self.slots.is_empty() {
            self.slots.resize_with(SLOTS, || None);
        }
        let key = ids.map(|id| id.as_u128());
        let at = self.seed.hash_one(key) as usize % SLOTS;
        let slot = &mut self.slots[at];
        let same = slot.as_ref().is_some_and(|held| {
            held.ids == ids
                && held.revision == grant.revision
                && held.operations == grant.permissions.operations
        });
        if !same {
            *slot = None;
        }
        slot.get_or_insert_with(|| {
            Box::new(Held {
                ids,
                revision: grant.revision,
                operations: grant.permissions.operations.clone(),
                permission: wire::permission_digest(grant, &grant.service_id.to_string()),
                pool: None,
            })
        })
    }

    /// [`wire::permission_digest`] of this grant, for its own service.
    pub(super) fn permission(&mut self, grant: &GrantSnapshot) -> &str {
        &self.held(grant).permission
    }

    /// Whether `digest` is what [`wire::permission_digest`] says of this
    /// grant and of a service that the exit named.
    pub(super) fn matches(&mut self, grant: &GrantSnapshot, service: &str, digest: &str) -> bool {
        if Uuid::try_parse(service) == Ok(grant.service_id)
            && service == grant.service_id.to_string()
        {
            self.permission(grant) == digest
        } else {
            wire::permission_digest(grant, service) == digest
        }
    }

    /// [`wire::http_pool_scope`] of this grant in this session.
    pub(super) fn pool_scope(&mut self, grant: &GrantSnapshot, session: &str, epoch: u64) -> &str {
        let held = self.held(grant);
        if !matches!(&held.pool, Some((id, at, _)) if id == session && *at == epoch) {
            held.pool = None;
        }
        let (_, _, scope) = held.pool.get_or_insert_with(|| {
            let scope = wire::http_pool_scope(grant, session, epoch);
            (session.to_owned(), epoch, scope)
        });
        scope
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tunnel_catalog::PermissionSet;

    fn grant() -> GrantSnapshot {
        let now = chrono::Utc::now();
        GrantSnapshot {
            tenant_id: Uuid::from_u128(1),
            principal_id: Uuid::from_u128(2),
            device_id: Uuid::from_u128(3),
            service_id: Uuid::from_u128(0xabc),
            revision: 5,
            permissions: PermissionSet {
                operations: ["http:invoke".to_owned()].into(),
            },
            constraints: serde_json::json!({}),
            valid_until: now,
            read_started_at: now,
        }
    }

    /// A kept digest is never one of another grant, however alike the two.
    #[test]
    fn a_kept_digest_is_what_the_grant_itself_gives() {
        let mut digests = GrantDigests::default();
        let mut grants = vec![grant(); 9];
        grants[1].tenant_id = Uuid::from_u128(9);
        grants[2].principal_id = Uuid::from_u128(9);
        grants[3].device_id = Uuid::from_u128(9);
        grants[4].service_id = Uuid::from_u128(9);
        grants[5].revision = 6;
        grants[6]
            .permissions
            .operations
            .insert("fs:read".to_owned());
        grants[7].permissions.operations.clear();
        for one_slot in [false, true] {
            for (first, second) in (0..81).map(|pair| (pair / 9, pair % 9)) {
                for grant in [&grants[first], &grants[second]] {
                    if one_slot {
                        // As if every grant had the same place.
                        let last = digests.slots.iter_mut().find_map(Option::take);
                        digests.slots.clear();
                        digests.slots.resize_with(SLOTS, || None);
                        let ids = [
                            grant.tenant_id,
                            grant.principal_id,
                            grant.device_id,
                            grant.service_id,
                        ];
                        let at = digests.seed.hash_one(ids.map(|id| id.as_u128()));
                        digests.slots[at as usize % SLOTS] = last;
                    }
                    let service = grant.service_id.to_string();
                    let fresh = wire::permission_digest(grant, &service);
                    assert_eq!(digests.permission(grant), fresh);
                    assert!(digests.matches(grant, &service, &fresh));
                    assert!(!digests.matches(grant, &service, "other"));
                    for (session, epoch) in [("a", 1), ("a", 2), ("b", 2), ("b", 2)] {
                        assert_eq!(
                            digests.pool_scope(grant, session, epoch),
                            wire::http_pool_scope(grant, session, epoch)
                        );
                    }
                    // A service in another spelling has a digest of its own.
                    let upper = service.to_uppercase();
                    assert_eq!(digests.matches(grant, &upper, &fresh), upper == service);
                    let other = wire::permission_digest(grant, &upper);
                    assert!(digests.matches(grant, &upper, &other));
                }
            }
        }
    }
}
