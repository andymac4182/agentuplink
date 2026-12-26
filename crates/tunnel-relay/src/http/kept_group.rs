//! What a relay last read of an exit group, kept for at most a second
//! (`exit_group_list_ms`). It only narrows a call to one exit: the caller, its
//! grant, the exit's service and owner are then read afresh, and any
//! difference throws the list away.

use std::{
    collections::{HashMap, VecDeque},
    sync::Arc,
    time::Duration,
};

use sha2::{Digest, Sha256};
use tokio::{sync::oneshot, time::Instant};
use tunnel_catalog::{AuthenticatedConsumer, ServiceCandidates};
use uuid::Uuid;

use super::exit_node_group::{Ask, AuthorizedMembers, Scope};
use crate::routing::AuthorityReadStart;

/// Lists of all callers together, and the members in them. A member takes
/// about 1 KiB.
const MAX_LISTS: usize = 1_024;
const MAX_KEPT_MEMBERS: usize = 8_192;

/// A digest of the caller, the group and the service, so that a list costs the
/// same for any caller and holds no name.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) struct Key([u8; 32]);

impl Key {
    pub(super) fn new(
        (issuer, subject): (&str, &str),
        group: Uuid,
        service: Uuid,
        ask: Ask,
    ) -> Self {
        let mut digest = Sha256::new();
        for part in [issuer, subject] {
            digest.update((part.len() as u64).to_be_bytes());
            digest.update(part);
        }
        digest.update(group);
        digest.update(service);
        // A list for one of these never serves another: each needs a
        // permission and a capability of its own.
        digest.update([match ask {
            Ask::Http => 0,
            Ask::Workload => 1,
            Ask::Connect => 2,
        }]);
        Self(digest.finalize().into())
    }
}

pub(super) struct GroupList {
    pub(super) consumer: AuthenticatedConsumer,
    pub(super) scope: Scope,
    /// Sorted, and each has the group's service.
    pub(super) members: Vec<Uuid>,
    pub(super) authorized: AuthorizedMembers,
    pub(super) since: AuthorityReadStart,
    began: Instant,
}

impl GroupList {
    /// `None` when the group was not read together, or has nothing to choose.
    pub(super) fn new(
        consumer: &AuthenticatedConsumer,
        scope: Scope,
        read: &ServiceCandidates,
        since: AuthorityReadStart,
        began: Instant,
    ) -> Option<Self> {
        let members = scope.members(&read.visible)?;
        if members.iter().any(|it| read.unreadable.contains(it)) {
            return None;
        }
        let mut authorized = read.authorized.clone()?;
        authorized.retain(|device, _| members.binary_search(device).is_ok());
        (!authorized.is_empty()).then(|| Self {
            consumer: consumer.clone(),
            scope,
            members,
            authorized,
            since,
            began,
        })
    }
}

/// For the task that hands out places, which owns the lists.
pub(super) enum ListCall {
    Get(Key, oneshot::Sender<Option<Arc<GroupList>>>),
    Put(Key, Arc<GroupList>),
    Forget(Key, Arc<GroupList>),
}

struct Entry {
    list: Arc<GroupList>,
    /// A call is reading the group again. The others still use this list.
    renewing: bool,
}

pub(super) struct GroupLists {
    keep: Duration,
    lists: HashMap<Key, Entry>,
    /// Oldest first. A list that was replaced leaves its place here.
    order: VecDeque<(Key, Instant)>,
    members: usize,
}

impl GroupLists {
    pub(super) fn new(keep: Duration) -> Self {
        Self {
            keep,
            lists: HashMap::new(),
            order: VecDeque::new(),
            members: 0,
        }
    }

    pub(super) fn answer(&mut self, call: ListCall) {
        let now = Instant::now();
        match call {
            ListCall::Get(key, reply) => {
                let _ = reply.send(self.get(key, now));
            }
            ListCall::Put(key, list) => self.put(key, list, now),
            ListCall::Forget(key, list) => {
                if self.holds(key, &list) {
                    self.remove(key);
                }
            }
        }
    }

    /// From half its time on, one call reads the group again while the others
    /// go on with the list, so that they don't all read at once.
    fn get(&mut self, key: Key, now: Instant) -> Option<Arc<GroupList>> {
        let entry = self.lists.get_mut(&key)?;
        let age = now.saturating_duration_since(entry.list.began);
        if age >= self.keep {
            self.remove(key);
            return None;
        }
        if age * 2 >= self.keep && !std::mem::replace(&mut entry.renewing, true) {
            return None;
        }
        Some(Arc::clone(&entry.list))
    }

    fn put(&mut self, key: Key, list: Arc<GroupList>, now: Instant) {
        // Of two reads at once the later one counts.
        if self
            .lists
            .get(&key)
            .is_some_and(|held| held.list.began >= list.began)
        {
            return;
        }
        self.remove(key);
        self.members += list.members.len();
        self.order.push_back((key, list.began));
        let renewing = false;
        self.lists.insert(key, Entry { list, renewing });
        while let Some(&(oldest, began)) = self.order.front() {
            let over = self.lists.len() > MAX_LISTS
                || self.members > MAX_KEPT_MEMBERS
                || self.order.len() > 2 * MAX_LISTS;
            if !over && now.saturating_duration_since(began) < self.keep {
                break;
            }
            self.order.pop_front();
            if self
                .lists
                .get(&oldest)
                .is_some_and(|held| held.list.began == began)
            {
                self.remove(oldest);
            }
        }
    }

    fn holds(&self, key: Key, list: &Arc<GroupList>) -> bool {
        self.lists
            .get(&key)
            .is_some_and(|held| Arc::ptr_eq(&held.list, list))
    }

    fn remove(&mut self, key: Key) {
        if let Some(gone) = self.lists.remove(&key) {
            self.members -= gone.list.members.len();
        }
    }
}

#[cfg(test)]
#[path = "kept_group_tests.rs"]
mod tests;
