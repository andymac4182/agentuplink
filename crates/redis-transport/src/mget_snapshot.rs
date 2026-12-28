//! Opt-in sharing of one atomic `MGET` across compatible reads.
//!
//! Common liveness or metadata keys are fetched once.  Each caller still
//! receives only its own row.  Snapshots are never reused across batches,
//! and requests from different isolation scopes never share a command.

use tokio::time::Instant;

use crate::{
    error::{Error, Kind, Stage, Violation},
    pipeline::{self, command_len},
    reply::{Value, Values},
    request::Request,
    shared::Shared,
};

/// Isolation that must match before two reads may share a snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Isolation {
    pub scope: Vec<u8>,
    pub connection: u64,
    pub db: i64,
    pub layout: u32,
    pub semantics: u32,
}

/// One compatible read: common keys plus this caller's row keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotRead {
    pub isolation: Isolation,
    pub common_keys: Vec<Vec<u8>>,
    pub row_keys: Vec<Vec<u8>>,
    pub reply_budget: usize,
    pub cancelled: bool,
}

/// Bounds for one shared snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SnapshotLimits {
    pub max_keys: usize,
    pub max_encoded: usize,
    pub max_reply: usize,
    /// Bytes charged to every caller for the common fields.
    pub common_charge: usize,
}

impl Default for SnapshotLimits {
    fn default() -> Self {
        Self {
            max_keys: 128,
            max_encoded: 16 * 1024,
            max_reply: 64 * 1024,
            common_charge: 64,
        }
    }
}

/// How a group of reads will be executed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Plan {
    /// One `MGET` of `keys`, then a projection per original index.
    Shared {
        keys: Vec<Vec<u8>>,
        members: Vec<Member>,
        encoded: usize,
    },
    /// Sharing is unsuitable; run these original indices independently.
    Independent(Vec<usize>),
    /// Several safe groups, in order.
    Split(Vec<Plan>),
}

/// Where one caller's values sit in the shared `MGET` reply.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    pub index: usize,
    pub slots: Vec<usize>,
}

/// One caller's projected row.  `None` means the key was missing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Projected {
    pub index: usize,
    pub values: Vec<Option<Vec<u8>>>,
}

/// Why a snapshot reply cannot be projected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnapshotError {
    Malformed,
    Cancelled,
}

/// Plan sharing for `reads`.  Mixed isolation, oversized encodings or a
/// caller whose budget cannot hold the common charge fall back or split.
#[must_use]
pub fn plan(reads: &[SnapshotRead], limits: SnapshotLimits) -> Plan {
    if reads.is_empty() {
        return Plan::Independent(Vec::new());
    }
    if reads.len() == 1 {
        return Plan::Independent(vec![0]);
    }
    let mut groups: Vec<Vec<usize>> = Vec::new();
    for (index, read) in reads.iter().enumerate() {
        if read.cancelled {
            continue;
        }
        if let Some(group) = groups.last_mut()
            && reads[group[0]].isolation == read.isolation
            && reads[group[0]].common_keys == read.common_keys
        {
            group.push(index);
            continue;
        }
        groups.push(vec![index]);
    }
    if groups.is_empty() {
        return Plan::Independent(Vec::new());
    }
    let planned: Vec<Plan> = groups
        .into_iter()
        .map(|group| plan_group(reads, &group, limits))
        .collect();
    if planned.len() == 1 {
        planned.into_iter().next().expect("one")
    } else {
        Plan::Split(planned)
    }
}

fn plan_group(reads: &[SnapshotRead], group: &[usize], limits: SnapshotLimits) -> Plan {
    if group.len() < 2 {
        return Plan::Independent(group.to_vec());
    }
    let common = &reads[group[0]].common_keys;
    let mut keys = common.clone();
    let mut members = Vec::new();
    for &index in group {
        let read = &reads[index];
        if read.reply_budget < limits.common_charge {
            return Plan::Independent(group.to_vec());
        }
        let mut slots: Vec<usize> = (0..common.len()).collect();
        for row in &read.row_keys {
            if let Some(at) = keys.iter().position(|key| key == row) {
                slots.push(at);
            } else {
                slots.push(keys.len());
                keys.push(row.clone());
            }
        }
        members.push(Member { index, slots });
    }
    if keys.len() > limits.max_keys {
        return split_or_fallback(reads, group, limits);
    }
    let Some(encoded) = mget_len(&keys, limits.max_encoded) else {
        return split_or_fallback(reads, group, limits);
    };
    let reply_charge = limits
        .common_charge
        .saturating_mul(group.len())
        .saturating_add(keys.len().saturating_mul(5));
    if reply_charge > limits.max_reply {
        return split_or_fallback(reads, group, limits);
    }
    Plan::Shared {
        keys,
        members,
        encoded,
    }
}

fn split_or_fallback(reads: &[SnapshotRead], group: &[usize], limits: SnapshotLimits) -> Plan {
    if group.len() <= 2 {
        return Plan::Independent(group.to_vec());
    }
    let mid = group.len() / 2;
    Plan::Split(vec![
        plan_group(reads, &group[..mid], limits),
        plan_group(reads, &group[mid..], limits),
    ])
}

fn mget_len(keys: &[Vec<u8>], limit: usize) -> Option<usize> {
    let mut fields: Vec<&[u8]> = Vec::with_capacity(1 + keys.len());
    fields.push(b"MGET");
    for key in keys {
        fields.push(key);
    }
    command_len(fields, limit)
}

/// Encode the planned `MGET` after the size check already stored on the plan.
pub fn encode_shared(plan: &Plan) -> Option<Vec<u8>> {
    let Plan::Shared { keys, encoded, .. } = plan else {
        return None;
    };
    let mut fields: Vec<&[u8]> = Vec::with_capacity(1 + keys.len());
    fields.push(b"MGET");
    for key in keys {
        fields.push(key);
    }
    pipeline::encode_command(&fields, *encoded).ok()
}

/// Project each live caller's own values from one `MGET` reply.
pub fn project(
    reply: &[u8],
    members: &[Member],
    cancelled: &[usize],
) -> Result<Vec<Projected>, SnapshotError> {
    let values = decode_mget_slices(reply)?;
    let mut out = Vec::new();
    for member in members {
        if cancelled.contains(&member.index) {
            continue;
        }
        let mut row = Vec::with_capacity(member.slots.len());
        for &slot in &member.slots {
            let value = *values.get(slot).ok_or(SnapshotError::Malformed)?;
            row.push(value.map(<[u8]>::to_vec));
        }
        out.push(Projected {
            index: member.index,
            values: row,
        });
    }
    Ok(out)
}

fn decode_mget_slices(reply: &[u8]) -> Result<Vec<Option<&[u8]>>, SnapshotError> {
    let mut values = Values::new(reply, 1);
    let Some(Value::Array(items)) = values.next() else {
        return Err(SnapshotError::Malformed);
    };
    if values.next().is_some() {
        return Err(SnapshotError::Malformed);
    }
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        match item {
            Value::Bulk(bytes) => out.push(Some(bytes)),
            Value::Null => out.push(None),
            _ => return Err(SnapshotError::Malformed),
        }
    }
    Ok(out)
}

/// Project each member after charging all of its materialized values (common
/// fields, row keys, and duplicate slots) against that caller's `reply_budget`
/// before allocating any per-caller buffers.
fn project_bounded(
    reply: &[u8],
    members: &[Member],
    reads: &[SnapshotRead],
) -> Result<Vec<Result<Projected, Error>>, SnapshotError> {
    let values = decode_mget_slices(reply)?;
    // Validate every slot index up front so a malformed reply is consistently
    // reported as framing failure for all members.
    for member in members {
        for &slot in &member.slots {
            if slot >= values.len() {
                return Err(SnapshotError::Malformed);
            }
        }
    }
    let mut out = Vec::with_capacity(members.len());
    for member in members {
        let budget = reads.get(member.index).map_or(0, |read| read.reply_budget);
        let mut required = 0usize;
        for &slot in &member.slots {
            if let Some(bytes) = values[slot] {
                required = required.saturating_add(bytes.len());
            }
        }
        if required > budget {
            out.push(Err(Error::unanswered(Kind::TooLarge)));
            continue;
        }
        let mut row = Vec::with_capacity(member.slots.len());
        for &slot in &member.slots {
            row.push(values[slot].map(<[u8]>::to_vec));
        }
        out.push(Ok(Projected {
            index: member.index,
            values: row,
        }));
    }
    Ok(out)
}

/// Independent command and key counts, for the reduction tests.
#[must_use]
pub fn unshared_cost(reads: &[SnapshotRead]) -> (usize, usize) {
    let commands = reads.iter().filter(|read| !read.cancelled).count();
    let keys = reads
        .iter()
        .filter(|read| !read.cancelled)
        .map(|read| read.common_keys.len() + read.row_keys.len())
        .sum();
    (commands, keys)
}

/// Shared command and key counts for a plan.  Splits add their parts.
#[must_use]
pub fn shared_cost(plan: &Plan) -> (usize, usize) {
    match plan {
        Plan::Shared { keys, .. } => (1, keys.len()),
        Plan::Independent(indices) => (indices.len(), 0),
        Plan::Split(parts) => parts.iter().fold((0, 0), |acc, part| {
            let next = shared_cost(part);
            (acc.0 + next.0, acc.1 + next.1)
        }),
    }
}

/// Execute a planned snapshot over `shared` within one absolute `deadline`.
///
/// Shared groups send one atomic `MGET` and project each caller's own slots.
/// Split groups run sequentially under the same `deadline`. Independent
/// groups fall back to one `MGET` per non-cancelled caller.
pub async fn execute_snapshot(
    shared: &Shared,
    reads: &[SnapshotRead],
    limits: SnapshotLimits,
    deadline: Instant,
) -> Vec<Result<Projected, Error>> {
    let planned = plan(reads, limits);
    let mut out = Vec::new();
    execute_plan(shared, reads, &planned, limits, deadline, &mut out).await;
    out
}

async fn execute_plan(
    shared: &Shared,
    reads: &[SnapshotRead],
    planned: &Plan,
    limits: SnapshotLimits,
    deadline: Instant,
    out: &mut Vec<Result<Projected, Error>>,
) {
    let mut stack = vec![planned];
    while let Some(step) = stack.pop() {
        match step {
            Plan::Split(parts) => {
                for part in parts.iter().rev() {
                    stack.push(part);
                }
            }
            Plan::Shared { keys, members, .. } => {
                let request = Request::new("MGET").args(keys.iter().map(Vec::as_slice));
                match shared
                    .run_bounded(request, deadline, limits.max_reply)
                    .await
                {
                    Ok(reply) => {
                        if reply.wire_bytes().len() > limits.max_reply {
                            let error = Error::unanswered(Kind::TooLarge);
                            for _ in members {
                                out.push(Err(error.clone()));
                            }
                        } else {
                            match project_bounded(reply.wire_bytes(), members, reads) {
                                Ok(rows) => out.extend(rows),
                                Err(SnapshotError::Malformed) => {
                                    let error =
                                        Error::unanswered(Kind::Protocol(Violation::Framing));
                                    for _ in members {
                                        out.push(Err(error.clone()));
                                    }
                                }
                                Err(SnapshotError::Cancelled) => {}
                            }
                        }
                    }
                    Err(error) => {
                        for _ in members {
                            out.push(Err(error.clone()));
                        }
                    }
                }
            }
            Plan::Independent(indices) => {
                for &index in indices {
                    let Some(read) = reads.get(index) else {
                        continue;
                    };
                    if read.cancelled {
                        continue;
                    }
                    let total = read.common_keys.len() + read.row_keys.len();
                    let request = Request::new("MGET").args(
                        read.common_keys
                            .iter()
                            .chain(read.row_keys.iter())
                            .map(Vec::as_slice),
                    );
                    match shared.run(request, deadline).await {
                        Ok(reply) => {
                            let member = Member {
                                index,
                                slots: (0..total).collect(),
                            };
                            match project_bounded(reply.wire_bytes(), &[member], reads) {
                                Ok(mut rows) => {
                                    if let Some(row) = rows.pop() {
                                        out.push(row);
                                    }
                                }
                                Err(SnapshotError::Malformed) => {
                                    out.push(Err(Error::unanswered(Kind::Protocol(
                                        Violation::Framing,
                                    ))));
                                }
                                Err(SnapshotError::Cancelled) => {}
                            }
                        }
                        Err(error) => out.push(Err(error)),
                    }
                }
            }
        }
    }
    let _ = Stage::Reply;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn isolation(scope: &[u8]) -> Isolation {
        Isolation {
            scope: scope.to_vec(),
            connection: 1,
            db: 0,
            layout: 1,
            semantics: 1,
        }
    }

    fn read(scope: &[u8], row: &[u8]) -> SnapshotRead {
        SnapshotRead {
            isolation: isolation(scope),
            common_keys: vec![b"live".to_vec(), b"meta".to_vec()],
            row_keys: vec![row.to_vec()],
            reply_budget: 256,
            cancelled: false,
        }
    }

    fn bulk_array(values: &[Option<&[u8]>]) -> Vec<u8> {
        let mut out = format!("*{}\r\n", values.len()).into_bytes();
        for value in values {
            match value {
                Some(bytes) => {
                    out.extend_from_slice(format!("${}\r\n", bytes.len()).as_bytes());
                    out.extend_from_slice(bytes);
                    out.extend_from_slice(b"\r\n");
                }
                None => out.extend_from_slice(b"$-1\r\n"),
            }
        }
        out
    }

    #[test]
    fn overlapping_keys_share_one_mget_and_each_caller_keeps_its_row() {
        let reads = [read(b"t1", b"row-a"), read(b"t1", b"row-b")];
        let planned = plan(&reads, SnapshotLimits::default());
        let Plan::Shared { keys, members, .. } = &planned else {
            panic!("{planned:?}");
        };
        assert_eq!(
            keys,
            &vec![
                b"live".to_vec(),
                b"meta".to_vec(),
                b"row-a".to_vec(),
                b"row-b".to_vec()
            ]
        );
        let reply = bulk_array(&[Some(b"1"), Some(b"m"), Some(b"a"), Some(b"b")]);
        let projected = project(&reply, members, &[]).unwrap();
        assert_eq!(projected[0].values[2], Some(b"a".to_vec()));
        assert_eq!(projected[1].values[2], Some(b"b".to_vec()));
        assert_eq!(projected[0].values[0], projected[1].values[0]);
        let (unshared_cmds, unshared_keys) = unshared_cost(&reads);
        let (shared_cmds, shared_keys) = shared_cost(&planned);
        assert_eq!((unshared_cmds, unshared_keys), (2, 6));
        assert_eq!((shared_cmds, shared_keys), (1, 4));
        assert!(
            encode_shared(&planned)
                .unwrap()
                .starts_with(b"*5\r\n$4\r\nMGET")
        );
    }

    #[test]
    fn missing_and_duplicate_keys_keep_each_occurrence() {
        let mut first = read(b"t1", b"row-a");
        first.row_keys = vec![b"dup".to_vec(), b"dup".to_vec(), b"gone".to_vec()];
        let second = read(b"t1", b"dup");
        let planned = plan(&[first, second], SnapshotLimits::default());
        let Plan::Shared { keys, members, .. } = planned else {
            panic!("shared");
        };
        assert_eq!(keys.iter().filter(|key| *key == b"dup").count(), 1);
        let reply = bulk_array(&[Some(b"1"), Some(b"m"), Some(b"d"), None]);
        let projected = project(&reply, &members, &[]).unwrap();
        assert_eq!(
            projected[0].values,
            vec![
                Some(b"1".to_vec()),
                Some(b"m".to_vec()),
                Some(b"d".to_vec()),
                Some(b"d".to_vec()),
                None
            ]
        );
        assert_eq!(projected[1].values[2], Some(b"d".to_vec()));
    }

    #[test]
    fn malformed_replies_are_refused() {
        let members = [Member {
            index: 0,
            slots: vec![0],
        }];
        assert_eq!(
            project(b"+OK\r\n", &members, &[]),
            Err(SnapshotError::Malformed)
        );
        assert_eq!(
            project(b"*1\r\n:1\r\n", &members, &[]),
            Err(SnapshotError::Malformed)
        );
        assert_eq!(
            project(b"*0\r\n", &members, &[]),
            Err(SnapshotError::Malformed)
        );
    }

    #[test]
    fn cancelled_callers_are_omitted_and_scopes_never_mix() {
        let mut cancelled = read(b"t1", b"row-a");
        cancelled.cancelled = true;
        let live = read(b"t1", b"row-b");
        let other = read(b"t2", b"row-c");
        let planned = plan(&[cancelled, live, other], SnapshotLimits::default());
        match planned {
            Plan::Split(parts) => {
                assert!(matches!(parts[0], Plan::Independent(_)));
                assert!(matches!(parts[1], Plan::Independent(_)));
            }
            other => panic!("{other:?}"),
        }

        let reads = [read(b"t1", b"row-a"), read(b"t1", b"row-b")];
        let Plan::Shared { members, .. } = plan(&reads, SnapshotLimits::default()) else {
            panic!("shared");
        };
        let reply = bulk_array(&[Some(b"1"), Some(b"m"), Some(b"a"), Some(b"b")]);
        let projected = project(&reply, &members, &[0]).unwrap();
        assert_eq!(projected.len(), 1);
        assert_eq!(projected[0].index, 1);
    }

    #[test]
    fn a_lease_removed_between_batches_is_visible_on_the_next_snapshot() {
        let reads = [read(b"t1", b"row-a"), read(b"t1", b"row-b")];
        let first = plan(&reads, SnapshotLimits::default());
        let Plan::Shared { members, .. } = &first else {
            panic!("shared");
        };
        let live = bulk_array(&[Some(b"lease"), Some(b"m"), Some(b"a"), Some(b"b")]);
        let projected = project(&live, members, &[]).unwrap();
        assert_eq!(projected[0].values[0], Some(b"lease".to_vec()));

        // The next batch is a new plan and a new MGET; it must not reuse
        // the previous snapshot after the lease key disappeared.
        let second = plan(&reads, SnapshotLimits::default());
        let Plan::Shared { members, .. } = &second else {
            panic!("shared");
        };
        let gone = bulk_array(&[None, Some(b"m"), Some(b"a"), Some(b"b")]);
        let projected = project(&gone, members, &[]).unwrap();
        assert_eq!(projected[0].values[0], None);
        assert_eq!(projected[1].values[0], None);
    }

    #[test]
    fn sharing_falls_back_when_the_budget_or_encoding_cannot_hold_it() {
        let mut tight = read(b"t1", b"row-a");
        tight.reply_budget = 8;
        let other = read(b"t1", b"row-b");
        let planned = plan(
            &[tight, other],
            SnapshotLimits {
                common_charge: 64,
                ..SnapshotLimits::default()
            },
        );
        assert!(matches!(planned, Plan::Independent(_)));

        let reads = [read(b"t1", b"row-a"), read(b"t1", b"row-b")];
        let planned = plan(
            &reads,
            SnapshotLimits {
                max_encoded: 8,
                ..SnapshotLimits::default()
            },
        );
        assert!(matches!(planned, Plan::Independent(_)));

        let lone = plan(&[read(b"t1", b"row-a")], SnapshotLimits::default());
        assert_eq!(lone, Plan::Independent(vec![0]));
    }

    #[test]
    fn different_connections_or_layouts_do_not_share() {
        let mut other = read(b"t1", b"row-b");
        other.isolation.connection = 2;
        let planned = plan(&[read(b"t1", b"row-a"), other], SnapshotLimits::default());
        assert!(matches!(planned, Plan::Split(_)));
    }
}
