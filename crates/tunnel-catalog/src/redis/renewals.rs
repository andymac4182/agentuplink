//! Group simultaneous owner renewals on the existing Redis maintenance lanes.
//!
//! The relay's maintenance window is 256 sessions. Sending each renewal as a
//! separate write can exhaust an AOF-always server's sync budget while its
//! CPU is mostly idle. Each group shares a Redis round trip, and one check of
//! what all owners of this process have in common: the incarnation, the Redis
//! run and the node's fence. Every row still has its own exact token and expiry.

use super::{AuthorityLane, REDIS_OPERATION_TIMEOUT, bound_run_id, lane, redis_timeout};
use crate::{CatalogError, UnknownWriteCause};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot},
    time::{Duration, Instant, timeout_at},
};

const ROWS: usize = 32;
const OUTSTANDING: usize = 256;
const GATHER: Duration = Duration::from_millis(1);
/// The owner record and the device.
type Keys = [String; 2];
/// The owner epoch, the session and when the new lease ends.
type Arguments = [String; 3];
type Answer = Result<bool, CatalogError>;

/// Who holds the leases, and what has to be true of Redis for all of them.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(super) struct Holder {
    /// The incarnation, the Redis run and the node's fence.
    pub(super) keys: [String; 3],
    /// The incarnation, the Redis run, the node and its boot.
    pub(super) args: [String; 4],
}

/// KEYS and ARGV begin with the [`Holder`]'s; two keys and three arguments
/// follow for each owner. The answer has one number for each owner, see
/// [`decode`].
///
/// An error in one row must not hide the answers for other owners. A Lua
/// error does not roll back earlier writes, including writes in that row.
/// Do not return raw Redis error strings or infer a successful renewal.
const SCRIPT: &str = r#"
local OK, STALE, FENCED, UNKNOWN = 1, 0, 2, 3
local function all(code)
  local replies = {}
  for i = 4, #KEYS, 2 do replies[#replies+1] = code end
  return replies
end
if redis.call('GET', KEYS[1]) ~= ARGV[1] then return all(STALE) end
if redis.call('GET', KEYS[2]) ~= ARGV[2] then return all(STALE) end
-- Task row M6-C40: a fenced boot cannot extend a lease.
local fence = redis.call('GET', KEYS[3])
if fence and fence ~= ARGV[4] then return all(FENCED) end
local clock = redis.call('TIME')
local now = tonumber(clock[1]) * 1000000 + tonumber(clock[2])
-- As in the other scripts: a stored date is whole microseconds.
local function date(v)
  return v and #v <= 19 and string.find(v, '^%-?%d+$') and tonumber(v) or nil
end
local function renew(owner, device, epoch, session, until_us)
  if redis.call('HGET', device, 'active') ~= '1' then return STALE end
  local held = redis.call('HMGET', owner, 'lease_expires_at_us', 'owner_epoch',
    'deployment_incarnation', 'node_id', 'boot_id', 'session_id')
  local lease = tonumber(until_us)
  local current_expiry = date(held[1])
  if not lease or not current_expiry or lease <= now or current_expiry <= now then return STALE end
  if held[2] ~= epoch or held[3] ~= ARGV[1] or held[4] ~= ARGV[3]
     or held[5] ~= ARGV[4] or held[6] ~= session then return STALE end
  redis.call('HSET', owner, 'lease_expires_at_us', until_us)
  redis.call('PEXPIREAT', owner, math.floor(lease / 1000))
  -- Task row M6-C63: every successful renewal of a live owner advances the
  -- device's last-seen time, so it is refreshed at the renewal rate while the
  -- device is connected and never by a stale or fenced owner.
  redis.call('HSET', device, 'last_seen_at_us', string.format('%.0f', now))
  return OK
end
local replies = {}
for i = 4, #KEYS, 2 do
  local a = 5 + (i - 4) / 2 * 3
  local ok, reply = pcall(renew, KEYS[i], KEYS[i+1], ARGV[a], ARGV[a+1], ARGV[a+2])
  replies[#replies+1] = ok and reply or UNKNOWN
end
return replies
"#;

struct Renewal {
    holder: Holder,
    keys: Keys,
    args: Arguments,
}

struct Request {
    // Tokio allocates queue slots in blocks. Keep the twelve strings
    // off empty slots and allocate only after admission.
    renewal: Box<Renewal>,
    deadline: Instant,
    reply: oneshot::Sender<Answer>,
    // The bound covers queued, gathering and dispatched requests together.
    _permit: OwnedSemaphorePermit,
}

#[derive(Clone)]
pub(super) struct Renewals {
    requests: mpsc::Sender<Request>,
    slots: Arc<Semaphore>,
}

impl Renewals {
    pub(super) fn start(lanes: Arc<Vec<AuthorityLane>>, next: Arc<AtomicUsize>) -> Self {
        let (requests, mut incoming) = mpsc::channel(OUTSTANDING);
        tokio::spawn(async move {
            while let Some(group) = gather(&mut incoming).await {
                let index = next.fetch_add(1, Ordering::Relaxed) % lanes.len();
                let lanes = Arc::clone(&lanes);
                // A stalled reply cannot serialize the next group behind
                // it. Each task holds at least one of the bounded permits.
                tokio::spawn(async move {
                    for group in by_holder(group) {
                        dispatch(&lanes[index], group).await;
                    }
                });
            }
        });
        Self {
            requests,
            slots: Arc::new(Semaphore::new(OUTSTANDING)),
        }
    }

    pub(super) async fn renew(&self, holder: Holder, keys: Keys, args: Arguments) -> Answer {
        // Validate separately so an invalid caller cannot reject a sibling.
        lane::reject_reserved_script_args(&holder.args, bound_run_id())?;
        lane::reject_reserved_script_args(&args, bound_run_id())?;
        let deadline = Instant::now() + REDIS_OPERATION_TIMEOUT;
        let permit = timeout_at(deadline, Arc::clone(&self.slots).acquire_owned())
            .await
            .map_err(|_| CatalogError::Database(redis_timeout()))?
            .map_err(|_| CatalogError::Database(redis_timeout()))?;
        let (reply, result) = oneshot::channel();
        self.requests
            .try_send(Request {
                renewal: Box::new(Renewal { holder, keys, args }),
                deadline,
                reply,
                _permit: permit,
            })
            .map_err(|_| CatalogError::Database(redis_timeout()))?;
        // Once accepted, losing the task cannot establish whether it wrote.
        result.await.unwrap_or_else(|_| Err(unconfirmed()))
    }
}

async fn gather(incoming: &mut mpsc::Receiver<Request>) -> Option<Vec<Request>> {
    let mut group = Vec::new();
    if incoming.recv_many(&mut group, ROWS).await == 0 {
        return None;
    }
    let end = Instant::now() + GATHER;
    while group.len() < ROWS {
        let space = ROWS - group.len();
        if !matches!(timeout_at(end, incoming.recv_many(&mut group, space)).await, Ok(n) if n > 0) {
            break;
        }
    }
    Some(group)
}

/// One group for each holder: nearly always one, since a relay is one holder.
fn by_holder(requests: Vec<Request>) -> Vec<Vec<Request>> {
    // Usually the entire batch belongs to one holder. Reuse the
    // receive buffer in that case, preserving arrival order.
    if let Some(first) = requests.first()
        && requests
            .iter()
            .skip(1)
            .all(|r| r.renewal.holder == first.renewal.holder)
    {
        return vec![requests];
    }
    let mut groups: Vec<Vec<Request>> = Vec::with_capacity(1);
    for request in requests {
        match groups
            .iter_mut()
            .find(|group| group[0].renewal.holder == request.renewal.holder)
        {
            Some(group) => group.push(request),
            None => groups.push(vec![request]),
        }
    }
    groups
}

fn unconfirmed() -> CatalogError {
    CatalogError::WriteOutcomeUnknown(UnknownWriteCause::InvalidReply)
}

// Reject a missing or extra row for the whole group. Otherwise decode each
// row independently, so a refusal never applies to the following session.
fn decode(row: i64) -> Answer {
    match row {
        1 => Ok(true),
        // Not this owner's any more, or not this authority's.
        0 => Ok(false),
        2 => Err(CatalogError::Conflict(crate::NODE_FENCED)),
        _ => Err(unconfirmed()),
    }
}

fn answer(result: &Result<Vec<i64>, CatalogError>, expected: usize, index: usize) -> Answer {
    match result {
        Ok(rows) if rows.len() == expected => rows
            .get(index)
            .copied()
            .map_or_else(|| Err(unconfirmed()), decode),
        Ok(_) => Err(unconfirmed()),
        Err(error) => Err(error.clone()),
    }
}

async fn dispatch(lane: &AuthorityLane, mut group: Vec<Request>) {
    let Some(first) = group.first_mut() else {
        return;
    };
    let holder = std::mem::take(&mut first.renewal.holder);
    let mut keys = Vec::with_capacity(3 + group.len() * 2);
    keys.extend(holder.keys);
    let mut args = Vec::with_capacity(4 + group.len() * 3);
    args.extend(holder.args);
    let mut pending = Vec::with_capacity(group.len());
    let mut deadline = Instant::now() + REDIS_OPERATION_TIMEOUT;
    for request in group {
        if request.reply.is_closed() {
            continue;
        }
        if Instant::now() >= request.deadline {
            let _ = request
                .reply
                .send(Err(CatalogError::Database(redis_timeout())));
            continue;
        }
        deadline = deadline.min(request.deadline);
        keys.extend(request.renewal.keys);
        args.extend(request.renewal.args);
        pending.push((request.reply, request._permit));
    }
    if pending.is_empty() {
        return;
    }
    let expected = pending.len();
    let result = lane
        .query_eval_before::<Vec<i64>>(deadline, SCRIPT, &keys, &args, true)
        .await;
    for (index, (reply, _permit)) in pending.into_iter().enumerate() {
        let _ = reply.send(answer(&result, expected, index));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn uncertain(answer: Answer) -> bool {
        matches!(
            answer,
            Err(CatalogError::WriteOutcomeUnknown(
                UnknownWriteCause::InvalidReply
            ))
        )
    }

    #[test]
    fn outcomes_keep_their_index_and_bad_rows_never_look_successful() {
        let result = Ok(vec![1, 0, 2, 3, -1, 4, 99, -10, 1]);
        for i in [0, 8] {
            assert!(matches!(answer(&result, 9, i), Ok(true)));
        }
        assert!(matches!(answer(&result, 9, 1), Ok(false)));
        assert!(answer(&result, 9, 2).unwrap_err().is_node_fenced());
        for i in 3..8 {
            assert!(uncertain(answer(&result, 9, i)));
        }
        // A group must be decoded as one array before this function is
        // called; its indexed rows still have to match the group size.
        assert!(uncertain(answer(&Ok(vec![1, 1]), 1, 0)));
        let one = Ok(vec![1]);
        assert!(matches!(answer(&one, 1, 0), Ok(true)));
    }

    #[test]
    fn incomplete_or_extended_batches_cannot_confirm_any_owner() {
        for result in [Ok(vec![]), Ok(vec![1]), Ok(vec![1, 1, 1])] {
            for i in 0..2 {
                assert!(uncertain(answer(&result, 2, i)));
            }
        }
        for cause in [
            UnknownWriteCause::ConnectionLost,
            UnknownWriteCause::ReplyTimeout,
        ] {
            let result = Err(CatalogError::WriteOutcomeUnknown(cause));
            for i in 0..ROWS {
                assert!(matches!(answer(&result, ROWS, i),
                    Err(CatalogError::WriteOutcomeUnknown(observed)) if observed == cause));
            }
        }
        assert!(matches!(
            answer(&Err(CatalogError::InvalidOwner), 2, 0),
            Err(CatalogError::InvalidOwner)
        ));
    }

    #[test]
    fn grouping_reuses_one_holder_and_preserves_order_across_boots() {
        let slots = Arc::new(Semaphore::new(3));
        let make = |epoch: &str| {
            let (reply, _) = oneshot::channel();
            Request {
                renewal: Box::new(Renewal {
                    holder: Holder::default(),
                    keys: Default::default(),
                    args: [epoch.into(), String::new(), String::new()],
                }),
                deadline: Instant::now() + REDIS_OPERATION_TIMEOUT,
                reply,
                _permit: Arc::clone(&slots).try_acquire_owned().unwrap(),
            }
        };
        let rows = vec![make("1"), make("2"), make("3")];
        let buffer = rows.as_ptr();
        let mut single = by_holder(rows);
        assert_eq!(single.len(), 1);
        let mut same = single.pop().unwrap();
        assert_eq!(same.as_ptr(), buffer);
        same[1].renewal.holder.args[3] = "different boot".into();
        let groups = by_holder(same);
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0].len(), 2);
        assert_eq!(groups[0][0].renewal.args[0], "1");
        assert_eq!(groups[0][1].renewal.args[0], "3");
        assert_eq!(groups[1][0].renewal.args[0], "2");
        assert_eq!(slots.available_permits(), 0);
        drop(groups);
        assert_eq!(slots.available_permits(), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn gather_has_a_fixed_limit_and_a_deadline_from_the_first_request() {
        let (tx, mut rx) = mpsc::channel(OUTSTANDING);
        let slots = Arc::new(Semaphore::new(OUTSTANDING));
        let mut waiters = Vec::new();
        for _ in 0..=ROWS {
            let (reply, wait) = oneshot::channel();
            waiters.push(wait);
            tx.try_send(Request {
                renewal: Box::new(Renewal {
                    holder: Holder::default(),
                    keys: Default::default(),
                    args: Default::default(),
                }),
                deadline: Instant::now() + REDIS_OPERATION_TIMEOUT,
                reply,
                _permit: Arc::clone(&slots).try_acquire_owned().unwrap(),
            })
            .unwrap();
        }
        let start = Instant::now();
        let first = gather(&mut rx).await.unwrap();
        assert_eq!(first.len(), ROWS);
        assert_eq!(Instant::now(), start);
        let second = gather(&mut rx).await.unwrap();
        assert_eq!(second.len(), 1);
        assert!(start.elapsed() >= GATHER && start.elapsed() < Duration::from_millis(10));
        assert_eq!(slots.available_permits(), OUTSTANDING - ROWS - 1);
        drop((first, second, tx));
        assert_eq!(slots.available_permits(), OUTSTANDING);
        assert!(gather(&mut rx).await.is_none());
    }
}
