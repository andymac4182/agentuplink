//! One export serves one target. Its owner serializes changes to the session
//! table and the target's single grant. Requests hold a handle until the last
//! await, including when the owner finishes a cancelled caller's lease command.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use tokio::time::Instant;
use tunnel_cua::Operation;
use tunnel_cua::lease::{LeaseGrant, LeaseRefusal, SessionId};
use tunnel_cua::outcome::{Completion, Dispatch};
use tunnel_cua::schema::Response as CuaResponse;
use tunnel_cua_device::{Dispatcher, SessionFacade};

use super::retention::{Retention, retention};
use super::{LeaseOutcome, MAX_SESSIONS, OwnerReply, Ready, Shared};

#[derive(Default)]
pub(super) struct Sessions {
    next: u64,
    by_binding: BTreeMap<String, Arc<Session>>,
    grant: Option<LeaseGrant>,
}

struct Session {
    facade: SessionFacade,
    born: Instant,
    last_finish_ns: AtomicU64,
    ambiguous_input: AtomicBool,
}

impl Session {
    fn age_ns(&self, now: Instant) -> u64 {
        u64::try_from(now.saturating_duration_since(self.born).as_nanos()).unwrap_or(u64::MAX)
    }

    fn policy(entry: &mut Arc<Self>, now: Instant, holder: Option<SessionId>) -> Retention {
        // The owner is the only source of handles. Exclusive access here
        // observes every completed handle's Drop, including cancellation.
        let idle = Arc::get_mut(entry).map(|session| {
            session
                .age_ns(now)
                .saturating_sub(*session.last_finish_ns.get_mut())
        });
        retention(
            idle,
            holder == Some(entry.facade.session()),
            entry.ambiguous_input.load(Ordering::Relaxed),
        )
    }
}

/// A single exchange. Dropping an unfinished input cannot establish that
/// the backend has stopped executing it.
pub(super) struct SessionUse {
    session: Arc<Session>,
    input_pending: bool,
}

impl SessionUse {
    pub(super) async fn handle(
        mut self,
        operation: Option<Operation>,
        bytes: &[u8],
        limit: u64,
    ) -> Dispatch {
        self.input_pending = operation.is_some_and(Operation::mutates_target);
        let dispatch = self.session.facade.handle(bytes, limit).await;
        self.input_pending &= matches!(dispatch, Dispatch::Dispatched(Completion::Unknown(_)));
        dispatch
    }

    #[cfg(test)]
    pub(super) fn id(&self) -> SessionId {
        self.session.facade.session()
    }
}

impl Drop for SessionUse {
    fn drop(&mut self) {
        if self.input_pending {
            self.session.ambiguous_input.store(true, Ordering::Relaxed);
        }
        self.session
            .last_finish_ns
            .fetch_max(self.session.age_ns(Instant::now()), Ordering::Relaxed);
    }
}

impl Sessions {
    /// An acknowledged supervisor stop has cleared the backend registries.
    /// Keep the ID counter monotonic across backend generations.
    pub(super) fn invalidate(&mut self, shared: &Shared) {
        self.by_binding.clear();
        self.grant = None;
        shared.counters.sessions.store(0, Ordering::Relaxed);
    }

    /// Reap lazily before admission, including before the holder's next
    /// request. Only a release acknowledged by the device frees the grant.
    async fn expire_idle(&mut self, shared: &Shared, now: Instant) {
        let Some(grant) = &self.grant else { return };
        let holder = grant.session();
        let Some(entry) = self
            .by_binding
            .values_mut()
            .find(|entry| entry.facade.session() == holder)
        else {
            return;
        };
        if Session::policy(entry, now, Some(holder)) == Retention::ReleaseLease
            && entry.facade.release_input_lease(grant).await.is_ok()
        {
            self.grant = None;
            shared
                .counters
                .idle_lease_releases
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    fn oldest_idle(&mut self, now: Instant) -> Option<String> {
        let holder = self.grant.as_ref().map(LeaseGrant::session);
        self.by_binding
            .iter_mut()
            .filter_map(
                |(binding, entry)| match Session::policy(entry, now, holder) {
                    Retention::Evictable { idle_ns } => Some((binding, idle_ns)),
                    _ => None,
                },
            )
            .max_by_key(|(_, idle_ns)| *idle_ns)
            .map(|(binding, _)| binding.clone())
    }

    pub(super) async fn admit(
        &mut self,
        binding: String,
        operation: &str,
        ready: &Ready,
        shared: &Shared,
    ) -> OwnerReply<SessionUse> {
        let now = Instant::now();
        self.expire_idle(shared, now).await;
        if let Some(entry) = self.by_binding.get(&binding) {
            return Ok(SessionUse {
                session: Arc::clone(entry),
                input_pending: false,
            });
        }
        let full = || {
            Box::new(CuaResponse::not_dispatched(
                operation,
                "session_capacity",
                "this export cannot admit another principal",
            ))
        };
        let next = self.next.checked_add(1).ok_or_else(full)?;
        if self.by_binding.len() >= MAX_SESSIONS {
            let victim = self.oldest_idle(now).ok_or_else(full)?;
            self.by_binding.remove(&victim);
            shared
                .counters
                .session_evictions
                .fetch_add(1, Ordering::Relaxed);
        }
        self.next = next;
        let session = Arc::new(Session {
            facade: SessionFacade::new(
                Arc::clone(&shared.state),
                Dispatcher::new(ready.endpoint, ready.permitted.clone())
                    .watching(ready.supervisor.lifecycle_epoch()),
                SessionId::new(next),
                shared.target.clone(),
            ),
            born: now,
            last_finish_ns: AtomicU64::new(0),
            ambiguous_input: AtomicBool::new(false),
        });
        self.by_binding.insert(binding, Arc::clone(&session));
        shared
            .counters
            .sessions
            .store(self.by_binding.len() as u64, Ordering::Relaxed);
        Ok(SessionUse {
            session,
            input_pending: false,
        })
    }

    pub(super) async fn lease(&mut self, request: SessionUse, acquire: bool) -> LeaseOutcome {
        let session = &request.session;
        if acquire {
            let grant = session.facade.acquire_input_lease().await?;
            self.grant = Some(grant.clone());
            Ok(Some(grant))
        } else {
            let held = self
                .grant
                .as_ref()
                .filter(|grant| grant.session() == session.facade.session())
                .ok_or(LeaseRefusal::NotHeld)?;
            session.facade.release_input_lease(held).await?;
            self.grant = None;
            session.ambiguous_input.store(false, Ordering::Relaxed);
            Ok(None)
        }
    }
}
