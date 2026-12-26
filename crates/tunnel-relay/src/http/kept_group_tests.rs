use super::*;
use chrono::{Duration as Days, Utc};
use std::collections::BTreeSet;
use tokio::time::advance;
use tunnel_catalog::{GrantSnapshot, PermissionSet};

const KEEP: Duration = Duration::from_secs(1);
const MS: Duration = Duration::from_millis(1);

fn key(n: u128) -> Key {
    Key::new(
        ("issuer", "caller"),
        Uuid::from_u128(n),
        Uuid::nil(),
        Ask::Http,
    )
}

/// A list that was read now.
fn list(members: usize) -> Arc<GroupList> {
    let consumer = AuthenticatedConsumer {
        tenant_id: Uuid::from_u128(1),
        principal_id: Uuid::from_u128(2),
    };
    let members: Vec<_> = (0..members as u128).map(Uuid::from_u128).collect();
    let grant = |&device_id: &Uuid| {
        let grant = GrantSnapshot {
            tenant_id: consumer.tenant_id,
            principal_id: consumer.principal_id,
            device_id,
            service_id: Uuid::nil(),
            revision: 1,
            permissions: PermissionSet {
                operations: BTreeSet::new(),
            },
            constraints: serde_json::json!({}),
            valid_until: Utc::now() + Days::minutes(1),
            read_started_at: Utc::now(),
        };
        (device_id, (grant, None))
    };
    Arc::new(GroupList {
        scope: Scope {
            tenant: consumer.tenant_id,
            principal: consumer.principal_id,
            group: Uuid::nil(),
            service: Uuid::nil(),
            ask: Ask::Http,
        },
        authorized: members.iter().map(grant).collect(),
        members,
        consumer,
        since: AuthorityReadStart::here(),
        began: Instant::now(),
    })
}

fn put(lists: &mut GroupLists, key: Key, list: &Arc<GroupList>) {
    lists.answer(ListCall::Put(key, Arc::clone(list)));
}

fn has(lists: &mut GroupLists, key: Key) -> bool {
    lists.get(key, Instant::now()).is_some()
}

#[tokio::test(start_paused = true)]
async fn one_call_renews_a_list_while_the_others_use_it() {
    let mut lists = GroupLists::new(KEEP);
    put(&mut lists, key(1), &list(2));
    advance(499 * MS).await;
    assert!(has(&mut lists, key(1)));
    advance(MS).await;
    assert!(!has(&mut lists, key(1)), "this call reads the group");
    for _ in 0..100 {
        assert!(has(&mut lists, key(1)));
    }
    // That call never came back.
    advance(500 * MS).await;
    assert!(!has(&mut lists, key(1)));
    assert_eq!((lists.lists.len(), lists.members), (0, 0));

    // Here it does, which starts the time again.
    put(&mut lists, key(1), &list(2));
    advance(600 * MS).await;
    assert!(!has(&mut lists, key(1)));
    put(&mut lists, key(1), &list(3));
    advance(499 * MS).await;
    assert!(has(&mut lists, key(1)));
    assert_eq!((lists.lists.len(), lists.members), (1, 3));
}

#[tokio::test(start_paused = true)]
async fn an_older_read_neither_replaces_nor_removes_a_newer_one() {
    let mut lists = GroupLists::new(KEEP);
    let old = list(1);
    advance(MS).await;
    let new = list(2);
    put(&mut lists, key(1), &new);
    put(&mut lists, key(1), &old);
    assert_eq!(lists.members, 2);
    lists.answer(ListCall::Forget(key(1), old));
    assert!(has(&mut lists, key(1)));
    lists.answer(ListCall::Forget(key(1), new));
    assert!(!has(&mut lists, key(1)));
}

#[tokio::test(start_paused = true)]
async fn lists_are_bounded_in_number_members_and_time() {
    let mut lists = GroupLists::new(KEEP);
    for n in 0..5_000 {
        put(&mut lists, key(n), &list(1));
        // The same key again and again leaves no more behind either.
        put(&mut lists, key(0), &list(1));
        advance(Duration::from_micros(10)).await;
        assert!(lists.lists.len() <= MAX_LISTS && lists.order.len() <= 2 * MAX_LISTS);
    }
    assert!(has(&mut lists, key(4_999)) && !has(&mut lists, key(1)));
    for n in 0..1_000 {
        put(&mut lists, key(n), &list(32));
        advance(Duration::from_micros(10)).await;
        assert!(lists.members <= MAX_KEPT_MEMBERS);
    }
    advance(KEEP).await;
    put(&mut lists, key(1), &list(1));
    assert_eq!(
        (lists.lists.len(), lists.members, lists.order.len()),
        (1, 1, 1)
    );
}

#[test]
fn every_part_of_a_call_tells_its_list_from_others() {
    let [a, b] = [1, 2].map(Uuid::from_u128);
    let keys = [
        Key::new(("ab", "c"), a, b, Ask::Http),
        Key::new(("a", "bc"), a, b, Ask::Http),
        Key::new(("ab", "c"), b, a, Ask::Http),
        Key::new(("ab", "c"), a, b, Ask::Workload),
        Key::new(("ab", "c"), a, b, Ask::Connect),
        Key::new(("ab", "d"), a, b, Ask::Http),
    ];
    let different: std::collections::HashSet<_> = keys.into_iter().collect();
    assert_eq!(different.len(), keys.len());
}
