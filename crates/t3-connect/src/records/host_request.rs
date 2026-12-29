use std::collections::BTreeMap;

mod retention;

use crate::contract::{
    host_request::{LIFETIME_DAYS, MAX_PENDING_PER_ADDRESS, MAX_PER_NETWORK_DAY, RETENTION_DAYS},
    wire::{HostRequestStatus, ReportedHost},
};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};

use super::{ATTEMPTS, Batch, Loaded, Records, StoreError, encode};

/// Requests kept for one address, whatever their state.
const MAX_KEPT: usize = 200;
const KEPT_SECONDS: i64 = (2 * LIFETIME_DAYS + RETENTION_DAYS) * 24 * 60 * 60;

/// All requests sent to one address.  One document, so its quotas and state
/// changes cannot race.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
struct Mailbox {
    /// Oldest first.
    requests: Vec<HostRequest>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct HostRequest {
    pub request_id: String,
    pub environment_id: String,
    pub environment_public_key: String,
    pub key_thumbprint: String,
    pub address_digest: String,
    /// Keyed digest of the sender's network, for quotas.
    pub network_digest: String,
    pub managed_tunnels: bool,
    pub reported: ReportedHost,
    pub status: HostRequestStatus,
    pub approver: Option<String>,
    pub created_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub decided_at: Option<DateTime<Utc>>,
}

impl HostRequest {
    /// Expiry applies on read, whether or not anything has written it.
    pub fn status_at(&self, now: DateTime<Utc>) -> HostRequestStatus {
        if self.status.is_active() && self.expires_at <= now {
            HostRequestStatus::Expired
        } else {
            self.status
        }
    }
}

pub struct NewHostRequest<'a> {
    pub request_id: String,
    pub environment_id: &'a str,
    pub environment_public_key: &'a str,
    pub key_thumbprint: String,
    pub address_digest: String,
    pub network_digest: String,
    pub managed_tunnels: bool,
    pub reported: ReportedHost,
}

#[derive(Clone, Debug)]
pub enum CreateOutcome {
    /// New, or the same key's identical live request.
    Request(Box<HostRequest>),
    RateLimited,
}

#[derive(Clone, Debug)]
pub enum TransitionOutcome {
    Moved(Box<HostRequest>),
    /// The request was not in a state the change starts from.
    Refused(Box<HostRequest>),
    NotFound,
}

/// Where a request id or an active key points.
#[derive(Clone, Debug, Deserialize, Serialize)]
struct Pointer {
    address_digest: String,
    request_id: String,
}

impl Records {
    fn mailbox_key(&self, address_digest: &str) -> String {
        self.key("host-mailbox", &[address_digest])
    }

    fn request_key(&self, request_id: &str) -> String {
        self.key("host-request", &[request_id])
    }

    fn active_key(&self, environment_id: &str, key_thumbprint: &str) -> String {
        self.key("host-key", &[environment_id, key_thumbprint])
    }

    async fn mailbox(&self, address_digest: &str) -> Result<Loaded<Mailbox>, StoreError> {
        self.load(&self.mailbox_key(address_digest), "host request")
            .await
    }

    /// Ask an address to approve a key, within the address's quotas.
    pub async fn create_host_request(
        &self,
        new: &NewHostRequest<'_>,
        now: DateTime<Utc>,
    ) -> Result<CreateOutcome, StoreError> {
        let active_key = self.active_key(new.environment_id, &new.key_thumbprint);
        let mailbox_key = self.mailbox_key(&new.address_digest);
        for _ in 0..ATTEMPTS {
            let (active, loaded) = self
                .load_pair::<Pointer, Mailbox>(
                    (&active_key, "host key"),
                    (&mailbox_key, "host request"),
                )
                .await?;
            let mut mailbox = loaded.value.unwrap_or_default();
            let mut batch = Batch::default();
            batch.unchanged_raw(&active_key, active.raw);
            batch.unchanged_raw(&mailbox_key, loaded.raw);

            let same_key = |request: &HostRequest| {
                request.environment_id == new.environment_id
                    && request.key_thumbprint == new.key_thumbprint
                    && request.status_at(now).is_active()
            };
            if let Some(current) = mailbox
                .requests
                .iter_mut()
                .find(|r| same_key(r) && r.managed_tunnels == new.managed_tunnels)
            {
                current.last_seen_at = now;
                let reused = current.clone();
                batch.set_for_owned(&mailbox_key, encode(&mailbox)?, KEPT_SECONDS);
                if self.commit(batch).await? {
                    return Ok(CreateOutcome::Request(Box::new(reused)));
                }
                continue;
            }

            let today = mailbox
                .requests
                .iter()
                .filter(|request| {
                    request.network_digest == new.network_digest
                        && request.created_at > now - Duration::hours(24)
                        && !matches!(
                            request.status,
                            HostRequestStatus::Approved | HostRequestStatus::Linked
                        )
                })
                .count();
            if today >= MAX_PER_NETWORK_DAY {
                return Ok(CreateOutcome::RateLimited);
            }

            // The key's owner could cancel these anyway: a new address or
            // capability replaces them.
            for request in mailbox.requests.iter_mut().filter(|r| same_key(r)) {
                decide(request, HostRequestStatus::Cancelled, now);
            }
            if let Some(pointer) = active
                .value
                .filter(|pointer| pointer.address_digest != new.address_digest)
            {
                let other_key = self.mailbox_key(&pointer.address_digest);
                let other = self.mailbox(&pointer.address_digest).await?;
                batch.unchanged_raw(&other_key, other.raw);
                if let Some(mut other) = other.value {
                    for request in other.requests.iter_mut().filter(|r| same_key(r)) {
                        decide(request, HostRequestStatus::Cancelled, now);
                    }
                    batch.set_for_owned(&other_key, encode(&other)?, KEPT_SECONDS);
                }
            }
            make_room(&mut mailbox, &new.network_digest, now);

            let request = HostRequest {
                request_id: new.request_id.clone(),
                environment_id: new.environment_id.to_owned(),
                environment_public_key: new.environment_public_key.to_owned(),
                key_thumbprint: new.key_thumbprint.clone(),
                address_digest: new.address_digest.clone(),
                network_digest: new.network_digest.clone(),
                managed_tunnels: new.managed_tunnels,
                reported: new.reported.clone(),
                status: HostRequestStatus::Pending,
                approver: None,
                created_at: now,
                last_seen_at: now,
                expires_at: now + Duration::days(LIFETIME_DAYS),
                decided_at: None,
            };
            mailbox.requests.push(request.clone());
            let pointer = encode(&Pointer {
                address_digest: new.address_digest.clone(),
                request_id: new.request_id.clone(),
            })?;
            batch.set_for_owned(&mailbox_key, encode(&mailbox)?, KEPT_SECONDS);
            batch.set_for(&self.request_key(&new.request_id), &pointer, KEPT_SECONDS);
            batch.set_for_owned(&active_key, pointer, KEPT_SECONDS);
            if self.commit(batch).await? {
                return Ok(CreateOutcome::Request(Box::new(request)));
            }
        }
        Err(StoreError::Contended)
    }

    pub async fn host_request(&self, request_id: &str) -> Result<Option<HostRequest>, StoreError> {
        let Some(pointer) = self
            .load::<Pointer>(&self.request_key(request_id), "host request")
            .await?
            .value
        else {
            return Ok(None);
        };
        Ok(self
            .mailbox(&pointer.address_digest)
            .await?
            .value
            .unwrap_or_default()
            .requests
            .into_iter()
            .find(|request| request.request_id == request_id))
    }

    /// Live pending and approved requests for these addresses, newest first.
    pub async fn active_host_requests(
        &self,
        address_digests: &[String],
        now: DateTime<Utc>,
    ) -> Result<Vec<HostRequest>, StoreError> {
        let keys = address_digests.iter().map(|it| self.mailbox_key(it));
        let keys: Vec<_> = keys.collect();
        let mailboxes: Vec<Option<Mailbox>> = self.load_all(&keys, "host request").await?;
        let requests = mailboxes.into_iter().flatten().flat_map(|it| it.requests);
        let mut requests: Vec<_> = requests
            .filter(|request| request.status_at(now).is_active())
            .collect();
        requests.sort_by_key(|request| std::cmp::Reverse(request.created_at));
        requests.truncate(100);
        Ok(requests)
    }

    /// Change a request once if it is live and `change` accepts it.
    /// `change` returns `false` to refuse, and then nothing is written.
    pub async fn change_host_request(
        &self,
        request_id: &str,
        now: DateTime<Utc>,
        mut change: impl FnMut(&mut HostRequest) -> bool,
    ) -> Result<TransitionOutcome, StoreError> {
        let Some(pointer) = self
            .load::<Pointer>(&self.request_key(request_id), "host request")
            .await?
            .value
        else {
            return Ok(TransitionOutcome::NotFound);
        };
        let key = self.mailbox_key(&pointer.address_digest);
        for _ in 0..ATTEMPTS {
            let loaded = self.mailbox(&pointer.address_digest).await?;
            let mut mailbox = loaded.value.unwrap_or_default();
            let Some(request) = mailbox
                .requests
                .iter_mut()
                .find(|request| request.request_id == request_id)
            else {
                return Ok(TransitionOutcome::NotFound);
            };
            if !request.status_at(now).is_active() || !change(request) {
                return Ok(TransitionOutcome::Refused(Box::new(request.clone())));
            }
            let moved = request.clone();
            let mut batch = Batch::default();
            batch.unchanged_raw(&key, loaded.raw);
            batch.set_for_owned(&key, encode(&mailbox)?, KEPT_SECONDS);
            if self.commit(batch).await? {
                return Ok(TransitionOutcome::Moved(Box::new(moved)));
            }
        }
        Err(StoreError::Contended)
    }
}

fn decide(request: &mut HostRequest, status: HostRequestStatus, now: DateTime<Utc>) {
    request.status = status;
    request.decided_at = Some(now);
}

/// Forget what is past its retention, and expire one pending request when
/// the address is at its limit.  The victim is the oldest of the network
/// that takes most room, the sender's own on a tie, so one network cannot
/// push out everyone else.
fn make_room(mailbox: &mut Mailbox, sender_network: &str, now: DateTime<Utc>) {
    mailbox
        .requests
        .retain(|request| request.expires_at + Duration::days(RETENTION_DAYS) > now);
    while mailbox.requests.len() >= MAX_KEPT {
        let oldest_decided = mailbox
            .requests
            .iter()
            .position(|request| !request.status_at(now).is_active())
            .unwrap_or(0);
        mailbox.requests.remove(oldest_decided);
    }
    let mut pending: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (at, request) in mailbox.requests.iter().enumerate() {
        if request.status_at(now) == HostRequestStatus::Pending {
            pending
                .entry(request.network_digest.clone())
                .or_default()
                .push(at);
        }
    }
    if pending.values().map(Vec::len).sum::<usize>() < MAX_PENDING_PER_ADDRESS {
        return;
    }
    let Some(largest) = pending.values().max_by_key(|group| group.len()) else {
        return;
    };
    let victim = pending
        .get(sender_network)
        .filter(|own| retention::displace_from_sender(own.len(), largest.len()))
        .unwrap_or(largest)[0];
    let victim = &mut mailbox.requests[victim];
    decide(victim, HostRequestStatus::Expired, now);
    victim.expires_at = now;
}
