//! Read the permissions of many open calls together.
//!
//! Every open call has its permission confirmed again about every 0.75 s, so
//! that taking one away ends the call within two seconds. Each of these was a
//! Redis script of its own: 20,000 open calls would ask 27,000 times a second.
//! A renewal has a second to spare, so those that arrive within
//! [`GATHER`] go into one script, whoever the callers are.
//!
//! Nothing is remembered from one group to the next. A row is read after the
//! last request that shares it has arrived, so its answer is at least as fresh
//! as one read for that request alone.

use super::{AuthorityLane, CachedReadOnlyScript, REDIS_OPERATION_TIMEOUT, redis_timeout};
use crate::CatalogError;
use redis::{FromRedisValue, Value};
use std::{
    collections::HashMap,
    sync::{
        Arc, LazyLock,
        atomic::{AtomicUsize, Ordering},
    },
};
use tokio::{
    sync::{Semaphore, mpsc, oneshot},
    time::{Duration, Instant, timeout_at},
};

/// How many different permissions one script reads. Redis serves nobody else
/// while a script runs.
const ROWS: usize = 32;
/// Requests of one group. Those for the same permission share a row.
const REQUESTS: usize = 1_024;
const GATHER: Duration = Duration::from_millis(5);
/// Groups whose answers are awaited. Without a limit they would pile up while
/// Redis pauses.
const IN_FLIGHT: usize = 64;

/// The grant, member, tenant, device, service, owner and fingerprint records.
type Keys = [String; 7];
/// The fingerprint, the tenant and the device.
type Arguments = [String; 3];
/// The grant, the owner and the identity, as [`super::DEVICE_CHALLENGE_SCRIPT`]
/// answers them.
pub(super) type Reply = Vec<Vec<String>>;
type Answer = Result<Arc<Reply>, CatalogError>;

/// What is the same for every request of a relay.
#[derive(Clone, Debug, Default)]
pub(super) struct Authority {
    /// The incarnation and the Redis run.
    pub(super) keys: [String; 2],
    /// The clock skew, the clock lag, the incarnation, the Redis run and the
    /// prefix of the credential records.
    pub(super) args: [String; 5],
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct Row {
    keys: Keys,
    args: Arguments,
}

/// When a caller asked, by its clock, in microseconds.
#[derive(Clone, Copy, Debug)]
pub(super) struct Asked {
    pub(super) at: i64,
    pub(super) started: i64,
}

struct Request {
    row: Row,
    asked: Asked,
    deadline: Instant,
    reply: oneshot::Sender<Answer>,
}

/// KEYS begins with the two of [`Authority`], ARGV with when the first caller
/// asked and the five of [`Authority`]. Seven keys and three arguments follow
/// for each row. `challenge` is the script for one.
///
/// An error in one row must not hide the answers of the others, and says
/// nothing but that it is one.
pub(super) static SCRIPT: LazyLock<String> = LazyLock::new(|| {
    [
        "local function challenge(KEYS, ARGV)\n",
        super::DEVICE_CHALLENGE_SOURCE.as_str(),
        r#"
end
local replies = {}
for i = 3, #KEYS, 7 do
  local a = 8 + (i - 3) / 7 * 3
  local ok, reply = pcall(challenge, {
    KEYS[i], KEYS[i+1], KEYS[i+2], KEYS[i+3], KEYS[i+4], KEYS[i+5],
    KEYS[1], KEYS[2], KEYS[i+6]
  }, {
    ARGV[1], ARGV[2], ARGV[3], ARGV[4], ARGV[5], ARGV[6],
    ARGV[a], ARGV[7], ARGV[a+1], ARGV[a+2]
  })
  replies[#replies+1] = ok and reply or {{'failed'}}
end
return replies
"#,
    ]
    .concat()
});
static CACHED: LazyLock<CachedReadOnlyScript> =
    LazyLock::new(|| CachedReadOnlyScript::new(&SCRIPT));

#[derive(Clone)]
pub(super) struct Challenges {
    requests: mpsc::Sender<Request>,
}

impl Challenges {
    pub(super) fn start(
        authority: Authority,
        lanes: Arc<Vec<AuthorityLane>>,
        next: Arc<AtomicUsize>,
    ) -> Self {
        let (requests, mut incoming) = mpsc::channel(REQUESTS);
        let authority = Arc::new(authority);
        tokio::spawn(async move {
            let in_flight = Arc::new(Semaphore::new(IN_FLIGHT));
            while let Some(group) = gather(&mut incoming).await {
                for rows in split(group) {
                    let Ok(place) = Arc::clone(&in_flight).acquire_owned().await else {
                        return;
                    };
                    let index = next.fetch_add(1, Ordering::Relaxed) % lanes.len();
                    let (lanes, authority) = (Arc::clone(&lanes), Arc::clone(&authority));
                    tokio::spawn(async move {
                        dispatch(&lanes[index], &authority, rows).await;
                        drop(place);
                    });
                }
            }
        });
        Self { requests }
    }

    pub(super) async fn read(&self, keys: Keys, args: Arguments, asked: Asked) -> Answer {
        let timed_out = || CatalogError::Database(redis_timeout());
        let deadline = Instant::now() + REDIS_OPERATION_TIMEOUT;
        let (reply, answer) = oneshot::channel();
        let request = Request {
            row: Row { keys, args },
            asked,
            deadline,
            reply,
        };
        timeout_at(deadline, async {
            self.requests.send(request).await.map_err(|_| timed_out())?;
            answer.await.unwrap_or_else(|_| Err(timed_out()))
        })
        .await
        .unwrap_or_else(|_| Err(timed_out()))
    }
}

async fn gather(incoming: &mut mpsc::Receiver<Request>) -> Option<Vec<Request>> {
    let mut group = Vec::new();
    if incoming.recv_many(&mut group, REQUESTS).await == 0 {
        return None;
    }
    let end = Instant::now() + GATHER;
    while group.len() < REQUESTS {
        let space = REQUESTS - group.len();
        if !matches!(timeout_at(end, incoming.recv_many(&mut group, space)).await, Ok(n) if n > 0) {
            break;
        }
    }
    Some(group)
}

struct Group {
    rows: Vec<Row>,
    /// Of the first that asked: every other one may only be promised less.
    asked: Asked,
    /// Who waits for which row.
    waiting: Vec<(usize, oneshot::Sender<Answer>)>,
}

/// Groups of at most [`ROWS`] different rows, without the requests that
/// nobody waits for any more.
fn split(requests: Vec<Request>) -> Vec<Group> {
    let mut groups: Vec<Group> = Vec::new();
    let mut places: HashMap<Row, (usize, usize)> = HashMap::with_capacity(requests.len());
    let now = Instant::now();
    for request in requests {
        if request.reply.is_closed() || now >= request.deadline {
            continue;
        }
        let (group, row) = match places.get(&request.row) {
            Some(&place) => place,
            None => {
                if groups.last().is_none_or(|group| group.rows.len() == ROWS) {
                    groups.push(Group {
                        rows: Vec::with_capacity(ROWS),
                        asked: request.asked,
                        waiting: Vec::new(),
                    });
                }
                let last = groups.len() - 1;
                let place = (last, groups[last].rows.len());
                groups[last].rows.push(request.row.clone());
                places.insert(request.row, place);
                place
            }
        };
        let group = &mut groups[group];
        if request.asked.started < group.asked.started {
            group.asked = request.asked;
        }
        group.waiting.push((row, request.reply));
    }
    groups
}

/// Every row by itself: one that is not an answer fails only its own callers.
fn decode(result: Result<Vec<Value>, CatalogError>, rows: usize) -> Vec<Answer> {
    let invalid = || CatalogError::Serialization("invalid Redis challenge reply".into());
    match result {
        Ok(replies) if replies.len() == rows => replies
            .into_iter()
            .map(|reply| {
                Reply::from_redis_value(reply)
                    .map(Arc::new)
                    .map_err(|_| invalid())
            })
            .collect(),
        Ok(_) => (0..rows).map(|_| Err(invalid())).collect(),
        Err(error) => (0..rows).map(|_| Err(error.clone())).collect(),
    }
}

async fn dispatch(lane: &AuthorityLane, authority: &Authority, group: Group) {
    let rows = group.rows.len();
    let mut keys = Vec::with_capacity(2 + rows * 7);
    keys.extend(authority.keys.iter().cloned());
    let mut args = Vec::with_capacity(7 + rows * 3);
    args.push(group.asked.at.to_string());
    args.push(group.asked.started.to_string());
    args.extend(authority.args.iter().cloned());
    for row in group.rows {
        keys.extend(row.keys);
        args.extend(row.args);
    }
    let answers = decode(lane.query_evalsha(&CACHED, &keys, &args).await, rows);
    for (row, reply) in group.waiting {
        let _ = reply.send(answers[row].clone());
    }
}
