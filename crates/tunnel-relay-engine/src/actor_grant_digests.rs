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
use std::borrow::Cow;
use std::collections::BTreeSet;
use std::hash::BuildHasher;
use std::sync::{Arc, Weak};
use tunnel_catalog::{GrantConstraints, GrantRevision, GrantSnapshot};
use uuid::Uuid;

/// As many calls can be on their way at once and each find its own.
const SLOTS: usize = 1024;
const PAGE_SIZE: usize = 32;
type Slot = Option<Box<Held>>;
type Page = [Slot; PAGE_SIZE];
type Index = [Option<Box<Page>>; SLOTS / PAGE_SIZE];
const _: () = assert!(SLOTS.is_multiple_of(PAGE_SIZE));

#[derive(Default)]
pub(super) struct GrantDigests {
    seed: foldhash::fast::RandomState,
    /// Allocate only the pages reached by this relay's grants.
    slots: Option<Box<Index>>,
    last_operations: LastOperations,
}

/// Permission identity belongs to the admission read. Evicting this
/// cache slot must not change the challenge expected by a live stream.
pub(super) struct Permission {
    /// Tenant, principal, device and service.
    ids: [Uuid; 4],
    pub(super) revision: GrantRevision,
    pub(super) digest: String,
}

struct Held {
    permission: Arc<Permission>,
    operations: Arc<BTreeSet<String>>,
    /// Only a live stream may keep a constraint value alive.
    constraints: Weak<GrantConstraints>,
    /// The session and epoch that the scope is for.
    pool: Option<(String, u64, String)>,
}

/// The constraints and expiry are specific to this stream's read. Neither
/// is a digest input. A fresh read is still required
/// for every challenge, including a refresh on a cleanly closed stream.
pub(super) struct StreamGrant {
    permission: Arc<Permission>,
    // None represents exactly the catalog default {}, never a wildcard.
    constraints: Option<Arc<GrantConstraints>>,
    pub(super) valid_until: chrono::DateTime<chrono::Utc>,
}

impl StreamGrant {
    pub(super) fn digest(&self) -> &str {
        &self.permission.digest
    }

    pub(super) fn revision(&self) -> GrantRevision {
        self.permission.revision
    }

    /// Compare all scoping fields independently of the permission digest.
    pub(super) fn same_scope(&self, current: &GrantSnapshot) -> bool {
        self.permission.ids == ids(current)
            && match &self.constraints {
                None => default_constraints(&current.constraints),
                Some(bound) => **bound == current.constraints,
            }
    }
}

/// Only the canonical lowercase service name matches without re-encoding.
pub(super) fn service_matches(id: Uuid, service: &str) -> bool {
    service.as_bytes()
        == id
            .hyphenated()
            .encode_lower(&mut Uuid::encode_buffer())
            .as_bytes()
}

fn default_constraints(value: &GrantConstraints) -> bool {
    value.as_object().is_some_and(|map| map.is_empty())
}

impl Held {
    /// Scope the comparison to this exact grant. Discard a non-matching
    /// value and never reuse a decision, read time or deadline.
    fn bind_constraints(&mut self, value: GrantConstraints) -> Option<Arc<GrantConstraints>> {
        if default_constraints(&value) {
            return None;
        }
        if let Some(live) = self.constraints.upgrade()
            && *live == value
        {
            return Some(live);
        }
        let bound = Arc::new(value);
        self.constraints = Arc::downgrade(&bound);
        Some(bound)
    }
}

fn ids(grant: &GrantSnapshot) -> [Uuid; 4] {
    [
        grant.tenant_id,
        grant.principal_id,
        grant.device_id,
        grant.service_id,
    ]
}

impl Permission {
    fn new(grant: &GrantSnapshot) -> Self {
        Self {
            ids: ids(grant),
            revision: grant.revision,
            digest: wire::permission_digest(
                grant,
                grant
                    .service_id
                    .hyphenated()
                    .encode_lower(&mut Uuid::encode_buffer()),
            ),
        }
    }
}

/// Different grants often permit the same small set of operation names.
/// Only share equal values. This weak hint owns neither the grant nor its
/// list and has no bearing on the digest or authorization decision.
#[derive(Default)]
struct LastOperations(Weak<BTreeSet<String>>);

impl LastOperations {
    fn share(&mut self, operations: Cow<'_, BTreeSet<String>>) -> Arc<BTreeSet<String>> {
        if let Some(last) = self.0.upgrade()
            && *last == *operations
        {
            return last;
        }
        let set = Arc::new(operations.into_owned());
        self.0 = Arc::downgrade(&set);
        set
    }
}

fn slot_at(slots: &mut Option<Box<Index>>, at: usize) -> &mut Slot {
    let index = slots.get_or_insert_with(Default::default);
    let page = index[at / PAGE_SIZE].get_or_insert_with(Default::default);
    &mut page[at % PAGE_SIZE]
}

impl GrantDigests {
    fn slot(&mut self, grant: &GrantSnapshot) -> (&mut Slot, &mut LastOperations) {
        let ids = ids(grant);
        let at = self.seed.hash_one(ids.map(|id| id.as_u128())) as usize % SLOTS;
        let slot = slot_at(&mut self.slots, at);
        let same = slot.as_ref().is_some_and(|held| {
            held.permission.ids == ids
                && held.permission.revision == grant.revision
                && *held.operations == grant.permissions.operations
        });
        if !same {
            *slot = None;
        }
        (slot, &mut self.last_operations)
    }

    /// [`wire::permission_digest`] of this grant, for its own service.
    pub(super) fn permission(&mut self, grant: &GrantSnapshot) -> &str {
        let (slot, common) = self.slot(grant);
        let held = slot.get_or_insert_with(|| {
            Box::new(Held {
                permission: Arc::new(Permission::new(grant)),
                operations: common.share(Cow::Borrowed(&grant.permissions.operations)),
                constraints: Weak::new(),
                pool: None,
            })
        });
        &held.permission.digest
    }

    /// Whether `digest` is what [`wire::permission_digest`] says of this
    /// grant and of a service that the exit named.
    pub(super) fn matches(&mut self, grant: &GrantSnapshot, service: &str, digest: &str) -> bool {
        if service_matches(grant.service_id, service) {
            self.permission(grant) == digest
        } else {
            wire::permission_digest(grant, service) == digest
        }
    }

    /// Keep the proof named in a unary OPEN until its matching challenge.
    /// Dispatch always reads fresh authority. A pending echo has no need
    /// for a private copy of the operations, constraints or read times.
    pub(super) fn bind_unary(&mut self, grant: GrantSnapshot) -> Arc<Permission> {
        let (held, _) = self.bind_owned(grant, None);
        Arc::clone(&held.permission)
    }

    fn bind_owned(
        &mut self,
        grant: GrantSnapshot,
        pool: Option<(&str, u64)>,
    ) -> (&mut Held, GrantConstraints) {
        let make_scope = |(session, epoch): (&str, u64)| {
            let scope = wire::http_pool_scope(&grant, session, epoch);
            (session.to_owned(), epoch, scope)
        };
        let (slot, common) = self.slot(&grant);
        let held = if let Some(held) = slot {
            if let Some(key) = pool
                && !matches!(&held.pool, Some((id, at, _)) if id==key.0 && *at==key.1)
            {
                held.pool = Some(make_scope(key));
            }
            held
        } else {
            // Compute both wire values while the read is intact. On a miss
            // this owned read also supplies the cache's exact comparison set.
            let permission = Arc::new(Permission::new(&grant));
            let pool = pool.map(make_scope);
            slot.insert(Box::new(Held {
                permission,
                pool,
                operations: common.share(Cow::Owned(grant.permissions.operations)),
                constraints: Weak::new(),
            }))
        };
        (held, grant.constraints)
    }

    /// Bind a stream to this exact read. Only HTTP needs a pool scope.
    /// Look up the operations once and leave them in the bounded cache.
    pub(super) fn bind_stream(
        &mut self,
        grant: GrantSnapshot,
        pool: Option<(&str, u64)>,
    ) -> (StreamGrant, Option<&str>) {
        let valid_until = grant.valid_until;
        let (held, constraints) = self.bind_owned(grant, pool);
        let constraints = held.bind_constraints(constraints);
        let scope = pool.and_then(|_| held.pool.as_ref().map(|(_, _, value)| value.as_str()));
        let bound = StreamGrant {
            permission: Arc::clone(&held.permission),
            constraints,
            valid_until,
        };
        (bound, scope)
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

    #[test]
    fn unary_admission_keeps_its_exact_proof_after_cache_replacement() {
        let mut digests = GrantDigests::default();
        let mut read = grant();
        let proof = digests.bind_unary(read.clone());
        let expected = wire::permission_digest(&read, &read.service_id.to_string());
        assert_eq!(proof.digest, expected);
        assert_eq!(proof.revision, read.revision);
        let again = digests.bind_unary(read.clone());
        assert!(Arc::ptr_eq(&proof, &again));

        read.permissions.operations.insert("echo:invoke".to_owned());
        let changed = digests.bind_unary(read.clone());
        assert_ne!(proof.digest, changed.digest);
        assert_eq!(proof.digest, expected);
        read.revision += 1;
        let newer = digests.bind_unary(read);
        assert_ne!(changed.revision, newer.revision);
        assert_ne!(changed.digest, newer.digest);
        assert_eq!(proof.digest, expected);
    }

    /// A kept digest is never one of another grant, however alike the two.
    #[test]
    fn the_index_grows_by_page_and_keeps_every_slot_independent() {
        let mut slots = None;
        let mut first = GrantDigests::default();
        let granted = grant();
        first.permission(&granted);
        let held = first.slot(&granted).0.take().unwrap();
        *slot_at(&mut slots, PAGE_SIZE - 1) = Some(held);
        assert_eq!(slots.as_ref().unwrap().iter().flatten().count(), 1);
        assert!(slot_at(&mut slots, PAGE_SIZE).is_none());
        assert_eq!(slots.as_ref().unwrap().iter().flatten().count(), 2);
        for i in 0..SLOTS {
            assert_eq!(slot_at(&mut slots, i).is_some(), i == PAGE_SIZE - 1);
        }
    }

    #[test]
    fn equal_operation_names_can_share_storage_but_never_an_authorization() {
        let mut digests = GrantDigests::default();
        let granted = grant();
        let (bound, _) = digests.bind_stream(granted.clone(), None);
        let first = Arc::clone(&digests.slot(&granted).0.as_ref().unwrap().operations);
        let mut other = granted.clone();
        other.principal_id = Uuid::from_u128(999);
        let digest = digests.permission(&other).to_owned();
        assert!(!bound.same_scope(&other));
        let names = &digests.slot(&other).0.as_ref().unwrap().operations;
        assert!(Arc::ptr_eq(&first, names));
        other.permissions.operations.insert("fs:read".to_owned());
        let (changed, _) = digests.bind_stream(other.clone(), None);
        assert_ne!(changed.digest(), digest);
        let names = &digests.slot(&other).0.as_ref().unwrap().operations;
        assert!(!Arc::ptr_eq(&first, names));
        assert_eq!(**names, other.permissions.operations);
        digests.slots = None;
        assert!(digests.last_operations.0.upgrade().is_none());
    }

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
                        let last = digests.slots.take().and_then(|mut index| {
                            index
                                .iter_mut()
                                .flatten()
                                .find_map(|page| page.iter_mut().find_map(Option::take))
                        });
                        let ids = [
                            grant.tenant_id,
                            grant.principal_id,
                            grant.device_id,
                            grant.service_id,
                        ];
                        let at = digests.seed.hash_one(ids.map(|id| id.as_u128()));
                        *slot_at(&mut digests.slots, at as usize % SLOTS) = last;
                    }
                    let service = grant.service_id.to_string();
                    let fresh = wire::permission_digest(grant, &service);
                    assert_eq!(digests.permission(grant), fresh);
                    assert!(digests.matches(grant, &service, &fresh));
                    assert!(!digests.matches(grant, &service, "other"));
                    for (session, epoch) in [("a", 1), ("a", 2), ("b", 2), ("b", 2)] {
                        assert_eq!(
                            digests
                                .bind_stream(grant.clone(), Some((session, epoch)))
                                .1
                                .unwrap(),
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

    #[test]
    fn stream_grants_share_only_the_matching_permission_and_survive_eviction() {
        let mut digests = GrantDigests::default();
        let first = grant();
        let (a, no_pool) = digests.bind_stream(first.clone(), None);
        assert!(no_pool.is_none());
        let mut later = first.clone();
        later.valid_until += chrono::Duration::seconds(5);
        later.constraints = serde_json::json!({"limit":1});
        let (b, _) = digests.bind_stream(later.clone(), None);
        assert!(Arc::ptr_eq(&a.permission, &b.permission));
        assert!(a.same_scope(&first));
        assert!(!a.same_scope(&later));
        assert!(b.same_scope(&later));
        assert_ne!(a.valid_until, b.valid_until);
        for id in 0..4 {
            let mut changed = first.clone();
            match id {
                0 => changed.tenant_id = Uuid::nil(),
                1 => changed.principal_id = Uuid::nil(),
                2 => changed.device_id = Uuid::nil(),
                _ => changed.service_id = Uuid::nil(),
            }
            assert!(!a.same_scope(&changed));
        }
        let digest = wire::permission_digest(&first, &first.service_id.to_string());
        let mut other = first.clone();
        other.permissions.operations.clear();
        let (c, _) = digests.bind_stream(other, None);
        assert!(!Arc::ptr_eq(&a.permission, &c.permission));
        assert_ne!(c.digest(), a.digest());
        digests.slots = None;
        assert_eq!(a.digest(), digest);
        assert_eq!(a.revision(), first.revision);
        assert!(a.same_scope(&first));
        assert!(b.same_scope(&later));
    }
    #[test]
    fn distinct_constraints_are_never_interchangeable_and_the_cache_cannot_keep_them_live() {
        let mut digests = GrantDigests::default();
        let original = grant();
        let (empty, _) = digests.bind_stream(original.clone(), None);
        assert!(empty.constraints.is_none());
        for value in [
            serde_json::Value::Null,
            serde_json::json!([]),
            serde_json::json!(""),
            serde_json::json!(false),
            serde_json::json!({"a":0}),
        ] {
            let mut current = original.clone();
            current.constraints = value;
            let (a, _) = digests.bind_stream(current.clone(), None);
            let (b, _) = digests.bind_stream(current.clone(), None);
            let weak = Arc::downgrade(a.constraints.as_ref().unwrap());
            assert!(weak.ptr_eq(&Arc::downgrade(b.constraints.as_ref().unwrap())));
            assert!(a.same_scope(&current));
            assert!(!empty.same_scope(&current));
            assert!(!b.same_scope(&original));
            let mut changed = current.clone();
            changed.constraints = serde_json::json!({"a":1});
            let (other, _) = digests.bind_stream(changed.clone(), None);
            let other_value = Arc::downgrade(other.constraints.as_ref().unwrap());
            assert!(!other.same_scope(&current));
            assert!(a.same_scope(&current));
            assert!(!a.same_scope(&changed));
            drop((a, b, other));
            assert!(weak.upgrade().is_none() && other_value.upgrade().is_none());
        }
    }
}
