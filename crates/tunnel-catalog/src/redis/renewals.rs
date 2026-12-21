//! Group simultaneous owner renewals on the existing Redis maintenance lanes.
//!
//! The relay's maintenance window is 64 sessions. Sending each renewal as a
//! separate write can exhaust an AOF-always server's sync budget while its
//! CPU is mostly idle. Each group shares a Redis round trip. Every row still
//! runs the single-owner script with its own exact token and expiry.

use super::{
    AuthorityLane, REDIS_OPERATION_TIMEOUT, SCRIPT_RENEW_OWNER, bound_run_id, lane, redis_timeout,
};
use crate::{CatalogError, UnknownWriteCause};
use std::sync::{
    Arc, LazyLock,
    atomic::{AtomicUsize, Ordering},
};
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot},
    time::{Duration, Instant, timeout_at},
};

const ROWS: usize = 32;
const OUTSTANDING: usize = 128;
const GATHER: Duration = Duration::from_millis(1);
type Keys = [String; 5];
type Arguments = [String; 7];
type Answer = Result<bool, CatalogError>;

// An error in one row must not hide the answers for other owners. A Lua
// error does not roll back earlier writes, including writes in that row.
// Do not return raw Redis error strings or infer a successful renewal.
static GROUP: LazyLock<String> = LazyLock::new(|| {
    [
        "local function renew(KEYS, ARGV)\n",
        SCRIPT_RENEW_OWNER,
        r#"
end
local replies = {}
for i = 1, #KEYS, 5 do
  local a = #replies * 7 + 1
  local ok, reply = pcall(renew, {unpack(KEYS, i, i+4)}, {unpack(ARGV, a, a+6)})
  replies[#replies+1] = ok and reply or {'unknown'}
end
return replies
"#,
    ]
    .concat()
});

struct Request {
    keys: Keys,
    args: Arguments,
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
                    dispatch(&lanes[index], group).await;
                });
            }
        });
        Self {
            requests,
            slots: Arc::new(Semaphore::new(OUTSTANDING)),
        }
    }

    pub(super) async fn renew(&self, keys: Keys, args: Arguments) -> Answer {
        // Validate separately so an invalid caller cannot reject a sibling.
        lane::reject_reserved_script_args(&args, bound_run_id())?;
        let deadline = Instant::now() + REDIS_OPERATION_TIMEOUT;
        let permit = timeout_at(deadline, Arc::clone(&self.slots).acquire_owned())
            .await
            .map_err(|_| CatalogError::Database(redis_timeout()))?
            .map_err(|_| CatalogError::Database(redis_timeout()))?;
        let (reply, result) = oneshot::channel();
        self.requests
            .try_send(Request {
                keys,
                args,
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
    let mut group = Vec::with_capacity(ROWS);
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

fn unconfirmed() -> CatalogError {
    CatalogError::WriteOutcomeUnknown(UnknownWriteCause::InvalidReply)
}

// Reject a missing or extra row for the whole group. Otherwise decode each
// row independently, so a refusal never applies to the following session.
fn decode(row: &redis::Value) -> Answer {
    let redis::Value::Array(values) = row else {
        return Err(unconfirmed());
    };
    let [redis::Value::BulkString(code)] = values.as_slice() else {
        return Err(unconfirmed());
    };
    match code.as_slice() {
        b"ok" => Ok(true),
        b"fenced" => Err(CatalogError::Conflict(crate::NODE_FENCED)),
        b"stale" | b"incarnation" | b"authority" => Ok(false),
        _ => Err(unconfirmed()),
    }
}

fn answer(result: &Result<redis::Value, CatalogError>, expected: usize, index: usize) -> Answer {
    match result {
        Ok(single) if expected == 1 => decode(single),
        Ok(redis::Value::Array(rows)) if rows.len() == expected => decode(&rows[index]),
        Ok(_) => Err(unconfirmed()),
        Err(error) => Err(error.clone()),
    }
}

async fn dispatch(lane: &AuthorityLane, group: Vec<Request>) {
    let mut keys = Vec::with_capacity(group.len() * 5);
    let mut args = Vec::with_capacity(group.len() * 7);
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
        keys.extend(request.keys);
        args.extend(request.args);
        pending.push((request.reply, request._permit));
    }
    if pending.is_empty() {
        return;
    }
    let expected = pending.len();
    let script = if expected == 1 {
        SCRIPT_RENEW_OWNER
    } else {
        &GROUP
    };
    let result = lane
        .query_eval_before(deadline, script, &keys, &args, true)
        .await;
    for (index, (reply, _permit)) in pending.into_iter().enumerate() {
        let _ = reply.send(answer(&result, expected, index));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use redis::Value;

    fn row(code: &str) -> Value {
        Value::Array(vec![Value::BulkString(code.as_bytes().to_vec())])
    }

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
        let result = Ok(Value::Array(vec![
            row("ok"),
            row("stale"),
            row("fenced"),
            row("authority"),
            row("incarnation"),
            row("unknown"),
            Value::Nil,
            row("unexpected"),
            row("ok"),
        ]));
        for i in [0, 8] {
            assert!(matches!(answer(&result, 9, i), Ok(true)));
        }
        for i in [1, 3, 4] {
            assert!(matches!(answer(&result, 9, i), Ok(false)));
        }
        assert!(answer(&result, 9, 2).unwrap_err().is_node_fenced());
        for i in 5..8 {
            assert!(uncertain(answer(&result, 9, i)));
        }
        assert!(uncertain(answer(&Ok(Value::Array(vec![row("ok")])), 1, 0)));
        assert!(matches!(answer(&Ok(row("ok")), 1, 0), Ok(true)));
    }

    #[test]
    fn incomplete_or_extended_batches_cannot_confirm_any_owner() {
        for result in [
            Ok(Value::Nil),
            Ok(Value::Array(vec![row("ok")])),
            Ok(Value::Array(vec![row("ok"), row("ok"), row("ok")])),
        ] {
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

    #[tokio::test(start_paused = true)]
    async fn gather_has_a_fixed_limit_and_a_deadline_from_the_first_request() {
        let (tx, mut rx) = mpsc::channel(OUTSTANDING);
        let slots = Arc::new(Semaphore::new(OUTSTANDING));
        let mut waiters = Vec::new();
        for _ in 0..=ROWS {
            let (reply, wait) = oneshot::channel();
            waiters.push(wait);
            tx.try_send(Request {
                keys: Default::default(),
                args: Default::default(),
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
