//! Opt-in sharing of one atomic `MGET` across compatible reads.
//!
//! Common liveness or metadata keys are fetched once.  Each caller still
//! receives only its own row.  Snapshots are never reused across batches,
//! and requests from different isolation scopes never share a command.

use std::{collections::HashMap, ops::Range};

use tokio::time::Instant;

use crate::{
    error::{Error, Kind, Stage, Violation},
    pipeline::{self, command_len},
    reply::{Value, Values},
    request::{DEC2, Request, digits, write_usize_dec},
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

/// Reusable storage for planning, encoding, and projecting one compatible
/// snapshot without owning copies of its key bytes.
#[derive(Default, Debug)]
pub struct SnapshotScratch {
    slots: Vec<usize>,
    members: Vec<(usize, Range<usize>)>,
    key_refs: Vec<(usize, bool, usize)>,
    table: Vec<usize>,
}

#[inline(always)]
fn bytes_eq(a: &[u8], b: &[u8]) -> bool {
    let len = a.len();
    if len != b.len() {
        return false;
    }
    if len == 0 {
        return true;
    }
    if a[0] != b[0] || a[len - 1] != b[len - 1] {
        return false;
    }
    if len <= 2 {
        return true;
    }
    if len <= 8 {
        let mut i = 1;
        while i < len - 1 {
            if a[i] != b[i] {
                return false;
            }
            i += 1;
        }
        return true;
    }
    a == b
}

#[inline(always)]
fn isolation_eq(a: &Isolation, b: &Isolation) -> bool {
    a.connection == b.connection
        && a.db == b.db
        && a.layout == b.layout
        && a.semantics == b.semantics
        && bytes_eq(&a.scope, &b.scope)
}

#[inline(always)]
fn common_keys_eq(a: &[Vec<u8>], b: &[Vec<u8>]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(a, b)| bytes_eq(a, b))
}

#[inline(always)]
fn key_bytes(reads: &[SnapshotRead], entry: (usize, bool, usize)) -> &[u8] {
    let (read_idx, is_common, key_idx) = entry;
    if is_common {
        &reads[read_idx].common_keys[key_idx]
    } else {
        &reads[read_idx].row_keys[key_idx]
    }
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
    let first = &reads[0];
    if reads.iter().all(|read| {
        !read.cancelled
            && isolation_eq(&read.isolation, &first.isolation)
            && common_keys_eq(&read.common_keys, &first.common_keys)
    }) {
        return plan_range(reads, 0..reads.len(), limits);
    }
    let mut groups: Vec<Vec<usize>> = Vec::new();
    for (index, read) in reads.iter().enumerate() {
        if read.cancelled {
            continue;
        }
        if let Some(group) = groups.last_mut()
            && isolation_eq(&reads[group[0]].isolation, &read.isolation)
            && common_keys_eq(&reads[group[0]].common_keys, &read.common_keys)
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
    if group
        .iter()
        .any(|&index| reads[index].reply_budget < limits.common_charge)
    {
        return Plan::Independent(group.to_vec());
    }
    if group.len() < 2 {
        return Plan::Independent(group.to_vec());
    }
    if let Some(plan) = plan_compatible(reads, group.iter().copied(), group.len(), group[0], limits)
    {
        return plan;
    }
    split_or_fallback(reads, group, limits)
}

fn plan_range(reads: &[SnapshotRead], range: Range<usize>, limits: SnapshotLimits) -> Plan {
    if range
        .clone()
        .any(|index| reads[index].reply_budget < limits.common_charge)
    {
        return Plan::Independent(range.collect());
    }
    if range.len() < 2 {
        return Plan::Independent(range.collect());
    }
    if let Some(plan) = plan_compatible(reads, range.clone(), range.len(), range.start, limits) {
        return plan;
    }
    split_or_fallback_range(reads, range, limits)
}

fn plan_compatible(
    reads: &[SnapshotRead],
    indices: impl Iterator<Item = usize> + Clone,
    group_len: usize,
    first_index: usize,
    limits: SnapshotLimits,
) -> Option<Plan> {
    let common = &reads[first_index].common_keys;
    if common.len() > limits.max_keys {
        return None;
    }
    let total_row_keys = indices.clone().fold(0usize, |total, index| {
        total.saturating_add(reads[index].row_keys.len())
    });
    let total_candidates = common.len().saturating_add(total_row_keys);
    let key_capacity = total_candidates.min(limits.max_keys.saturating_add(1));
    let mut keys = Vec::with_capacity(key_capacity);
    keys.extend(common.iter().cloned());
    let mut members = Vec::with_capacity(group_len);
    if total_candidates <= 24 {
        for index in indices {
            let read = &reads[index];
            let mut slots = Vec::with_capacity(common.len().saturating_add(read.row_keys.len()));
            slots.extend(0..common.len());
            for row in &read.row_keys {
                if let Some(at) = keys.iter().position(|key| key == row) {
                    slots.push(at);
                } else {
                    let at = keys.len();
                    keys.push(row.clone());
                    if keys.len() > limits.max_keys {
                        return None;
                    }
                    slots.push(at);
                }
            }
            members.push(Member { index, slots });
        }
    } else {
        let mut lookup: HashMap<&[u8], usize> = HashMap::with_capacity(key_capacity);
        for (slot, key) in common.iter().enumerate() {
            lookup.entry(key.as_slice()).or_insert(slot);
        }
        for index in indices {
            let read = &reads[index];
            let mut slots = Vec::with_capacity(common.len().saturating_add(read.row_keys.len()));
            slots.extend(0..common.len());
            for row in &read.row_keys {
                if let Some(&at) = lookup.get(row.as_slice()) {
                    slots.push(at);
                } else {
                    let at = keys.len();
                    keys.push(row.clone());
                    if keys.len() > limits.max_keys {
                        return None;
                    }
                    lookup.insert(row.as_slice(), at);
                    slots.push(at);
                }
            }
            members.push(Member { index, slots });
        }
    }
    let encoded = mget_len(&keys, limits.max_encoded)?;
    let reply_charge = limits
        .common_charge
        .saturating_mul(group_len)
        .saturating_add(keys.len().saturating_mul(5));
    if reply_charge > limits.max_reply {
        return None;
    }
    Some(Plan::Shared {
        keys,
        members,
        encoded,
    })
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

fn split_or_fallback_range(
    reads: &[SnapshotRead],
    range: Range<usize>,
    limits: SnapshotLimits,
) -> Plan {
    if range.len() <= 2 {
        return Plan::Independent(range.collect());
    }
    let mid = range.start + range.len() / 2;
    Plan::Split(vec![
        plan_range(reads, range.start..mid, limits),
        plan_range(reads, mid..range.end, limits),
    ])
}

fn mget_fields(keys: &[Vec<u8>]) -> impl Iterator<Item = &[u8]> + Clone {
    std::iter::once(b"MGET".as_slice()).chain(keys.iter().map(Vec::as_slice))
}

fn mget_len(keys: &[Vec<u8>], limit: usize) -> Option<usize> {
    command_len(mget_fields(keys), limit)
}

/// Plan one compatible group and encode its `MGET` into reusable buffers.
///
/// A `false` result means the caller should use [`plan`] for the full fallback
/// behavior. Key bytes remain borrowed from `reads`; only their indices are
/// stored in `scratch`.
pub fn plan_and_encode_into(
    reads: &[SnapshotRead],
    limits: SnapshotLimits,
    scratch: &mut SnapshotScratch,
    encoded: &mut Vec<u8>,
) -> bool {
    scratch.slots.clear();
    scratch.members.clear();
    scratch.key_refs.clear();
    scratch.table.clear();
    encoded.clear();

    if reads.len() < 2 {
        return false;
    }
    let first = &reads[0];
    if first.cancelled
        || first.reply_budget < limits.common_charge
        || first.common_keys.len() > limits.max_keys
    {
        return false;
    }
    if reads[1..].iter().any(|read| {
        read.cancelled
            || !isolation_eq(&read.isolation, &first.isolation)
            || !common_keys_eq(&read.common_keys, &first.common_keys)
            || read.reply_budget < limits.common_charge
    }) {
        return false;
    }

    let total_row_keys = reads.iter().fold(0usize, |total, read| {
        total.saturating_add(read.row_keys.len())
    });
    let common_len = first.common_keys.len();
    let total_candidates = common_len.saturating_add(total_row_keys);
    let total_slots = reads
        .len()
        .saturating_mul(common_len)
        .saturating_add(total_row_keys);
    scratch.slots.reserve(total_slots);
    scratch.members.reserve(reads.len());
    scratch
        .key_refs
        .reserve(total_candidates.min(limits.max_keys));

    let mut fields_len = 10usize;
    if fields_len > limits.max_encoded {
        return reject_scratch(scratch, encoded);
    }
    for key in &first.common_keys {
        let Some(field_len) = 5usize
            .checked_add(fast_digits(key.len()))
            .and_then(|n| n.checked_add(key.len()))
        else {
            return reject_scratch(scratch, encoded);
        };
        let Some(next) = fields_len.checked_add(field_len) else {
            return reject_scratch(scratch, encoded);
        };
        if next > limits.max_encoded {
            return reject_scratch(scratch, encoded);
        }
        fields_len = next;
    }
    scratch
        .key_refs
        .extend((0..common_len).map(|index| (0, true, index)));

    let use_table = total_candidates > 24;
    if use_table && !prepare_table(scratch, total_candidates, limits.max_keys) {
        return reject_scratch(scratch, encoded);
    }
    if use_table {
        for (common_index, key) in first.common_keys.iter().enumerate() {
            let _ = insert_table_key(
                reads,
                &scratch.key_refs,
                &mut scratch.table,
                key,
                common_index,
            );
        }
    }

    for (read_idx, read) in reads.iter().enumerate() {
        let start = scratch.slots.len();
        if common_len == 1 {
            scratch.slots.push(0);
        } else if common_len > 1 {
            scratch.slots.extend(0..common_len);
        }
        for (row_idx, row) in read.row_keys.iter().enumerate() {
            let existing = if use_table {
                find_table_key(reads, &scratch.key_refs, &scratch.table, row)
            } else {
                scratch
                    .key_refs
                    .iter()
                    .position(|&entry| bytes_eq(key_bytes(reads, entry), row))
            };
            let slot = if let Some(slot) = existing {
                slot
            } else {
                if scratch.key_refs.len() >= limits.max_keys {
                    return reject_scratch(scratch, encoded);
                }
                let slot = scratch.key_refs.len();
                scratch.key_refs.push((read_idx, false, row_idx));
                let Some(field_len) = 5usize
                    .checked_add(fast_digits(row.len()))
                    .and_then(|n| n.checked_add(row.len()))
                else {
                    return reject_scratch(scratch, encoded);
                };
                let Some(next) = fields_len.checked_add(field_len) else {
                    return reject_scratch(scratch, encoded);
                };
                if next > limits.max_encoded {
                    return reject_scratch(scratch, encoded);
                }
                fields_len = next;
                if use_table {
                    let _ =
                        insert_table_key(reads, &scratch.key_refs, &mut scratch.table, row, slot);
                }
                slot
            };
            scratch.slots.push(slot);
        }
        scratch.members.push((read_idx, start..scratch.slots.len()));
    }

    let Some(field_count) = scratch.key_refs.len().checked_add(1) else {
        return reject_scratch(scratch, encoded);
    };
    let Some(header_len) = 3usize.checked_add(fast_digits(field_count)) else {
        return reject_scratch(scratch, encoded);
    };
    let Some(encoded_len) = fields_len.checked_add(header_len) else {
        return reject_scratch(scratch, encoded);
    };
    if encoded_len > limits.max_encoded {
        return reject_scratch(scratch, encoded);
    }
    let reply_charge = limits
        .common_charge
        .saturating_mul(reads.len())
        .saturating_add(scratch.key_refs.len().saturating_mul(5));
    if reply_charge > limits.max_reply {
        return reject_scratch(scratch, encoded);
    }

    encoded.reserve(encoded_len);
    let mut stage = [0u8; 256];
    let mut at = 0usize;
    stage[at] = b'*';
    at += 1;
    write_stage_decimal(&mut stage, &mut at, field_count);
    stage[at..at + 12].copy_from_slice(b"\r\n$4\r\nMGET\r\n");
    at += 12;
    for &entry in &scratch.key_refs {
        let key = key_bytes(reads, entry);
        if key.len() <= 232 {
            if at + 16 + key.len() > stage.len() {
                encoded.extend_from_slice(&stage[..at]);
                at = 0;
            }
            stage[at] = b'$';
            at += 1;
            write_stage_decimal(&mut stage, &mut at, key.len());
            stage[at..at + 2].copy_from_slice(b"\r\n");
            at += 2;
            crate::request::copy_short(&mut stage[at..at + key.len()], key);
            at += key.len();
            stage[at..at + 2].copy_from_slice(b"\r\n");
            at += 2;
        } else {
            if at > 0 {
                encoded.extend_from_slice(&stage[..at]);
                at = 0;
            }
            stage[at] = b'$';
            at += 1;
            write_stage_decimal(&mut stage, &mut at, key.len());
            stage[at..at + 2].copy_from_slice(b"\r\n");
            at += 2;
            encoded.extend_from_slice(&stage[..at]);
            at = 0;
            encoded.extend_from_slice(key);
            encoded.extend_from_slice(b"\r\n");
        }
    }
    if at > 0 {
        encoded.extend_from_slice(&stage[..at]);
    }
    debug_assert_eq!(encoded.len(), encoded_len);
    true
}

#[inline(always)]
fn fast_digits(n: usize) -> usize {
    if n < 10 {
        1
    } else if n < 100 {
        2
    } else if n < 1_000 {
        3
    } else {
        digits(n)
    }
}

#[inline(always)]
fn write_stage_decimal(stage: &mut [u8; 256], at: &mut usize, number: usize) {
    if number < 10 {
        stage[*at] = b'0' + number as u8;
        *at += 1;
    } else if number < 100 {
        let pair = number * 2;
        stage[*at..*at + 2].copy_from_slice(&DEC2[pair..pair + 2]);
        *at += 2;
    } else if number < 1_000 {
        stage[*at] = b'0' + (number / 100) as u8;
        let pair = (number % 100) * 2;
        stage[*at + 1..*at + 3].copy_from_slice(&DEC2[pair..pair + 2]);
        *at += 3;
    } else {
        let mut decimal = [0; 20];
        let digits = write_usize_dec(&mut decimal, number);
        stage[*at..*at + digits.len()].copy_from_slice(digits);
        *at += digits.len();
    }
}

fn reject_scratch(scratch: &mut SnapshotScratch, encoded: &mut Vec<u8>) -> bool {
    scratch.slots.clear();
    scratch.members.clear();
    scratch.key_refs.clear();
    encoded.clear();
    false
}

fn prepare_table(scratch: &mut SnapshotScratch, candidates: usize, max_keys: usize) -> bool {
    const EMPTY: usize = usize::MAX;
    let candidate_bound = candidates.min(max_keys.saturating_add(1));
    let Some(table_len) = candidate_bound
        .saturating_mul(2)
        .max(2)
        .checked_next_power_of_two()
    else {
        return false;
    };
    scratch.table.resize(table_len, EMPTY);
    scratch.table.fill(EMPTY);
    true
}

#[inline(always)]
fn hash_key(key: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for &byte in key {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

#[inline]
fn find_table_key(
    reads: &[SnapshotRead],
    key_refs: &[(usize, bool, usize)],
    table: &[usize],
    key: &[u8],
) -> Option<usize> {
    if table.is_empty() {
        return None;
    }
    let mask = table.len() - 1;
    let mut index = hash_key(key) as usize & mask;
    loop {
        let slot = table[index];
        if slot == usize::MAX {
            return None;
        }
        if bytes_eq(key_bytes(reads, key_refs[slot]), key) {
            return Some(slot);
        }
        index = (index + 1) & mask;
    }
}

#[inline]
fn insert_table_key(
    reads: &[SnapshotRead],
    key_refs: &[(usize, bool, usize)],
    table: &mut [usize],
    key: &[u8],
    slot: usize,
) -> Option<usize> {
    let mask = table.len() - 1;
    let mut index = hash_key(key) as usize & mask;
    loop {
        let existing = table[index];
        if existing == usize::MAX {
            table[index] = slot;
            return None;
        }
        if bytes_eq(key_bytes(reads, key_refs[existing]), key) {
            return Some(existing);
        }
        index = (index + 1) & mask;
    }
}

/// Encode the planned `MGET` after the size check already stored on the plan.
pub fn encode_shared(plan: &Plan) -> Option<Vec<u8>> {
    let Plan::Shared { keys, encoded, .. } = plan else {
        return None;
    };
    pipeline::encode_fields(mget_fields(keys), *encoded)
}

/// Project each live caller's own values from one `MGET` reply.
pub fn project(
    reply: &[u8],
    members: &[Member],
    cancelled: &[usize],
) -> Result<Vec<Projected>, SnapshotError> {
    with_decoded_mget_slices(reply, |values| {
        let live_members = members
            .iter()
            .filter(|member| !cancelled.contains(&member.index))
            .count();
        let mut out = Vec::with_capacity(live_members);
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
    })
}

/// Project each member into reusable offsets using the member ranges in `scratch`.
///
/// Each `Some(range)` in `values_out` slices `&reply[range]`; `None` means a
/// missing key. Both output vectors keep their allocations so callers can reuse
/// them across distinct replies that are dropped between calls.
pub fn project_into(
    reply: &[u8],
    scratch: &SnapshotScratch,
    cancelled: &[usize],
    values_out: &mut Vec<Option<Range<usize>>>,
    rows_out: &mut Vec<(usize, Range<usize>)>,
) -> Result<(), SnapshotError> {
    values_out.clear();
    rows_out.clear();
    let has_cancelled = !cancelled.is_empty();
    with_decoded_mget_ranges(reply, |values| {
        if !has_cancelled {
            values_out.reserve(scratch.slots.len());
            rows_out.reserve(scratch.members.len());
        }
        for &(member_index, ref slots) in &scratch.members {
            if has_cancelled && cancelled.contains(&member_index) {
                continue;
            }
            let start = values_out.len();
            for &slot in &scratch.slots[slots.clone()] {
                let Some(value) = values.get(slot) else {
                    values_out.clear();
                    rows_out.clear();
                    return Err(SnapshotError::Malformed);
                };
                values_out.push((value.0 != usize::MAX).then_some(value.0..value.1));
            }
            rows_out.push((member_index, start..values_out.len()));
        }
        Ok(())
    })
}

/// Project each member into reusable offsets using an existing shared plan.
///
/// Each `Some(range)` in `values_out` slices `&reply[range]`; `None` means a
/// missing key. Both output vectors keep their allocations so callers can reuse
/// them across distinct replies that are dropped between calls.
pub fn project_borrowed(
    reply: &[u8],
    members: &[Member],
    cancelled: &[usize],
    values_out: &mut Vec<Option<Range<usize>>>,
    rows_out: &mut Vec<(usize, Range<usize>)>,
) -> Result<(), SnapshotError> {
    values_out.clear();
    rows_out.clear();
    let has_cancelled = !cancelled.is_empty();
    with_decoded_mget_ranges(reply, |values| {
        if !has_cancelled {
            let total_slots = members.iter().fold(0usize, |total, member| {
                total.saturating_add(member.slots.len())
            });
            values_out.reserve(total_slots);
            rows_out.reserve(members.len());
        }
        for member in members {
            if has_cancelled && cancelled.contains(&member.index) {
                continue;
            }
            let start = values_out.len();
            for &slot in &member.slots {
                let Some(value) = values.get(slot) else {
                    values_out.clear();
                    rows_out.clear();
                    return Err(SnapshotError::Malformed);
                };
                values_out.push((value.0 != usize::MAX).then_some(value.0..value.1));
            }
            rows_out.push((member.index, start..values_out.len()));
        }
        Ok(())
    })
}

#[inline(always)]
fn with_decoded_mget_slices<'a, R>(
    reply: &'a [u8],
    f: impl FnOnce(&[Option<&'a [u8]>]) -> Result<R, SnapshotError>,
) -> Result<R, SnapshotError> {
    let mut values = Values::new(reply, 1);
    let Some(Value::Array(items)) = values.next() else {
        return Err(SnapshotError::Malformed);
    };
    if values.next().is_some() {
        return Err(SnapshotError::Malformed);
    }
    let len = items.len();
    if len > reply.len() / 5 {
        return Err(SnapshotError::Malformed);
    }
    if len <= 32 {
        let mut buf = [None; 32];
        let mut items = items;
        let mut decoded = 0;
        for item in items.by_ref() {
            buf[decoded] = mget_slice(item)?;
            decoded += 1;
        }
        if decoded != len || !items.is_exhausted() {
            return Err(SnapshotError::Malformed);
        }
        return f(&buf[..decoded]);
    }
    if len <= 128 {
        return with_decoded_mget_slices_medium(items, len, f);
    }
    with_decoded_mget_slices_heap(items, len, f)
}

#[inline(never)]
fn with_decoded_mget_slices_medium<'a, R>(
    items: Values<'a>,
    len: usize,
    f: impl FnOnce(&[Option<&'a [u8]>]) -> Result<R, SnapshotError>,
) -> Result<R, SnapshotError> {
    let mut buf = [None; 128];
    let mut items = items;
    let mut decoded = 0;
    for item in items.by_ref() {
        buf[decoded] = mget_slice(item)?;
        decoded += 1;
    }
    if decoded != len || !items.is_exhausted() {
        return Err(SnapshotError::Malformed);
    }
    f(&buf[..decoded])
}

#[cold]
#[inline(never)]
fn with_decoded_mget_slices_heap<'a, R>(
    items: Values<'a>,
    len: usize,
    f: impl FnOnce(&[Option<&'a [u8]>]) -> Result<R, SnapshotError>,
) -> Result<R, SnapshotError> {
    let mut out = Vec::with_capacity(len);
    let mut items = items;
    let mut decoded = 0;
    for item in items.by_ref() {
        out.push(mget_slice(item)?);
        decoded += 1;
    }
    if decoded != len || !items.is_exhausted() {
        return Err(SnapshotError::Malformed);
    }
    f(&out)
}

const MISSING_RANGE: (usize, usize) = (usize::MAX, 0);

#[inline(always)]
fn with_decoded_mget_ranges<R>(
    reply: &[u8],
    f: impl FnOnce(&[(usize, usize)]) -> Result<R, SnapshotError>,
) -> Result<R, SnapshotError> {
    let mut values = Values::new(reply, 1);
    let Some(Value::Array(items)) = values.next() else {
        return Err(SnapshotError::Malformed);
    };
    if values.next().is_some() {
        return Err(SnapshotError::Malformed);
    }
    let len = items.len();
    if len > reply.len() / 5 {
        return Err(SnapshotError::Malformed);
    }
    if len <= 32 {
        let mut buf = [MISSING_RANGE; 32];
        let mut items = items;
        let mut decoded = 0;
        while let Some(item) = items.next() {
            buf[decoded] = mget_range(reply, reply.len(), items.remaining_len(), item)?;
            decoded += 1;
        }
        if decoded != len || !items.is_exhausted() {
            return Err(SnapshotError::Malformed);
        }
        return f(&buf[..decoded]);
    }
    if len <= 128 {
        return with_decoded_mget_ranges_medium(reply, items, len, f);
    }
    with_decoded_mget_ranges_heap(reply, items, len, f)
}

#[inline(never)]
fn with_decoded_mget_ranges_medium<R>(
    reply: &[u8],
    items: Values<'_>,
    len: usize,
    f: impl FnOnce(&[(usize, usize)]) -> Result<R, SnapshotError>,
) -> Result<R, SnapshotError> {
    let mut buf = [MISSING_RANGE; 128];
    let mut items = items;
    let mut decoded = 0;
    while let Some(item) = items.next() {
        buf[decoded] = mget_range(reply, reply.len(), items.remaining_len(), item)?;
        decoded += 1;
    }
    if decoded != len || !items.is_exhausted() {
        return Err(SnapshotError::Malformed);
    }
    f(&buf[..decoded])
}

#[cold]
#[inline(never)]
fn with_decoded_mget_ranges_heap<R>(
    reply: &[u8],
    items: Values<'_>,
    len: usize,
    f: impl FnOnce(&[(usize, usize)]) -> Result<R, SnapshotError>,
) -> Result<R, SnapshotError> {
    let mut out = Vec::with_capacity(len);
    let mut items = items;
    let mut decoded = 0;
    while let Some(item) = items.next() {
        out.push(mget_range(reply, reply.len(), items.remaining_len(), item)?);
        decoded += 1;
    }
    if decoded != len || !items.is_exhausted() {
        return Err(SnapshotError::Malformed);
    }
    f(&out)
}

#[inline(always)]
fn mget_range(
    reply: &[u8],
    total: usize,
    remaining: usize,
    value: Value<'_>,
) -> Result<(usize, usize), SnapshotError> {
    match value {
        Value::Bulk(bytes) => {
            let after = total
                .checked_sub(remaining)
                .ok_or(SnapshotError::Malformed)?;
            let end = after.checked_sub(2).ok_or(SnapshotError::Malformed)?;
            let start = end
                .checked_sub(bytes.len())
                .ok_or(SnapshotError::Malformed)?;
            debug_assert_eq!(&reply[start..end], bytes);
            Ok((start, end))
        }
        Value::Null => Ok(MISSING_RANGE),
        _ => Err(SnapshotError::Malformed),
    }
}

#[inline(always)]
fn mget_slice<'a>(value: Value<'a>) -> Result<Option<&'a [u8]>, SnapshotError> {
    match value {
        Value::Bulk(bytes) => Ok(Some(bytes)),
        Value::Null => Ok(None),
        _ => Err(SnapshotError::Malformed),
    }
}

/// Project each member after charging all of its materialized values (common
/// fields, row keys, and duplicate slots) against that caller's `reply_budget`
/// before allocating any per-caller buffers.
fn project_bounded(
    reply: &[u8],
    members: &[Member],
    reads: &[SnapshotRead],
) -> Result<Vec<Result<Projected, Error>>, SnapshotError> {
    with_decoded_mget_slices(reply, |values| {
        // Validate every slot index up front so a malformed reply is consistently
        // reported as framing failure for all members.
        for member in members {
            for &slot in &member.slots {
                if values.get(slot).is_none() {
                    return Err(SnapshotError::Malformed);
                }
            }
        }
        let mut out = Vec::with_capacity(members.len());
        for member in members {
            let budget = reads.get(member.index).map_or(0, |read| read.reply_budget);
            let mut required = 0usize;
            for &slot in &member.slots {
                if let Some(bytes) = *values.get(slot).ok_or(SnapshotError::Malformed)? {
                    required = required.saturating_add(bytes.len());
                }
            }
            if required > budget {
                out.push(Err(Error::unanswered(Kind::TooLarge)));
                continue;
            }
            let mut row = Vec::with_capacity(member.slots.len());
            for &slot in &member.slots {
                row.push((*values.get(slot).ok_or(SnapshotError::Malformed)?).map(<[u8]>::to_vec));
            }
            out.push(Ok(Projected {
                index: member.index,
                values: row,
            }));
        }
        Ok(out)
    })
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
    fn projection_paths_reject_unscanned_or_impossibly_large_arrays() {
        let members = [Member {
            index: 0,
            slots: Vec::new(),
        }];
        let mut scratch = SnapshotScratch::default();
        scratch.members.push((0, 0..0));
        for reply in [
            &b"*1\r\n$1\r\na\r\n$1\r\nb\r\n"[..],
            b"*2\r\n$1\r\na\r\n",
            b"*9999999\r\n",
            b"*9999999999999999999\r\n",
        ] {
            assert_eq!(project(reply, &members, &[]), Err(SnapshotError::Malformed));

            let mut values_out = vec![Some(0..0)];
            let mut rows_out = vec![(9, 0..0)];
            assert_eq!(
                project_into(reply, &scratch, &[], &mut values_out, &mut rows_out),
                Err(SnapshotError::Malformed)
            );
            assert!(values_out.is_empty());
            assert!(rows_out.is_empty());

            values_out.push(Some(0..0));
            rows_out.push((9, 0..0));
            assert_eq!(
                project_borrowed(reply, &members, &[], &mut values_out, &mut rows_out),
                Err(SnapshotError::Malformed)
            );
            assert!(values_out.is_empty());
            assert!(rows_out.is_empty());
        }

        let empty_reply = b"*0\r\n";
        let expected = Ok(vec![Projected {
            index: 0,
            values: Vec::new(),
        }]);
        assert_eq!(project(empty_reply, &members, &[]), expected);

        let mut values_out = Vec::new();
        let mut rows_out = Vec::new();
        assert_eq!(
            project_into(empty_reply, &scratch, &[], &mut values_out, &mut rows_out),
            Ok(())
        );
        assert!(values_out.is_empty());
        assert_eq!(rows_out, vec![(0, 0..0)]);

        assert_eq!(
            project_borrowed(empty_reply, &members, &[], &mut values_out, &mut rows_out),
            Ok(())
        );
        assert!(values_out.is_empty());
        assert_eq!(rows_out, vec![(0, 0..0)]);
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
    fn one_tight_reply_budget_keeps_the_whole_compatible_group_independent() {
        let mut reads = vec![
            read(b"t1", b"row-a"),
            read(b"t1", b"row-b"),
            read(b"t1", b"row-c"),
            read(b"t1", b"row-d"),
        ];
        reads[0].reply_budget = 8;
        let limits = SnapshotLimits {
            common_charge: 64,
            ..SnapshotLimits::default()
        };

        assert_eq!(plan(&reads, limits), Plan::Independent(vec![0, 1, 2, 3]));
    }

    #[test]
    fn different_connections_or_layouts_do_not_share() {
        let mut other = read(b"t1", b"row-b");
        other.isolation.connection = 2;
        let planned = plan(&[read(b"t1", b"row-a"), other], SnapshotLimits::default());
        assert!(matches!(planned, Plan::Split(_)));
    }

    fn large_duplicate_reads() -> Vec<SnapshotRead> {
        let common = vec![
            b"common:dup".to_vec(),
            b"common:meta".to_vec(),
            b"common:dup".to_vec(),
        ];
        let long = vec![b'x'; 97];
        (0..4)
            .map(|read_idx| {
                let mut snapshot = read(b"t1", b"unused");
                snapshot.common_keys = common.clone();
                snapshot.row_keys = vec![
                    b"common:dup".to_vec(),
                    format!("repeat:{}", read_idx % 2).into_bytes(),
                    format!("repeat:{}", read_idx % 2).into_bytes(),
                    long.clone(),
                    format!("unique:{read_idx}:0").into_bytes(),
                    format!("unique:{read_idx}:1").into_bytes(),
                    format!("unique:{read_idx}:2").into_bytes(),
                ];
                snapshot
            })
            .collect()
    }

    #[test]
    fn scratch_encoding_matches_plan_with_duplicates_hash_table_and_long_keys() {
        let reads = large_duplicate_reads();
        let limits = SnapshotLimits::default();
        let planned = plan(&reads, limits);
        let Plan::Shared {
            keys,
            members,
            encoded: expected_len,
        } = &planned
        else {
            panic!("expected one shared plan: {planned:?}");
        };
        assert!(reads.iter().map(|read| read.row_keys.len()).sum::<usize>() + 3 > 24);
        assert!(keys.iter().any(|key| key.len() > 64));

        let expected = encode_shared(&planned).unwrap();
        assert_eq!(expected.len(), *expected_len);
        let mut scratch = SnapshotScratch::default();
        let mut encoded = Vec::new();
        assert!(plan_and_encode_into(
            &reads,
            limits,
            &mut scratch,
            &mut encoded
        ));
        assert_eq!(encoded, expected);

        let actual_members: Vec<Member> = scratch
            .members
            .iter()
            .map(|(index, slots)| Member {
                index: *index,
                slots: scratch.slots[slots.clone()].to_vec(),
            })
            .collect();
        assert_eq!(&actual_members, members);
        assert_eq!(scratch.key_refs.len(), keys.len());
        for (key, &entry) in keys.iter().zip(&scratch.key_refs) {
            assert_eq!(key.as_slice(), key_bytes(&reads, entry));
        }
    }

    #[test]
    fn borrowed_projection_matches_owned_project_for_both_member_sources() {
        let mut reads = vec![
            read(b"t1", b"row-a"),
            read(b"t1", b"row-b"),
            read(b"t1", b"row-c"),
        ];
        reads[0].common_keys = vec![b"live".to_vec(), b"meta".to_vec(), b"live".to_vec()];
        reads[1].common_keys = reads[0].common_keys.clone();
        reads[2].common_keys = reads[0].common_keys.clone();
        reads[0].row_keys = vec![b"dup".to_vec(), b"dup".to_vec(), b"missing".to_vec()];
        reads[1].row_keys = vec![b"dup".to_vec(), b"row-b".to_vec()];

        let planned = plan(&reads, SnapshotLimits::default());
        let Plan::Shared { keys, members, .. } = &planned else {
            panic!("expected one shared plan: {planned:?}");
        };
        let reply_values: Vec<Option<Vec<u8>>> = keys
            .iter()
            .enumerate()
            .map(|(index, key)| {
                if key == b"missing" || index == 1 {
                    None
                } else {
                    Some(format!("value-{index}").into_bytes())
                }
            })
            .collect();
        let reply_slices: Vec<Option<&[u8]>> =
            reply_values.iter().map(|value| value.as_deref()).collect();
        let reply = bulk_array(&reply_slices);
        let cancelled = [1];
        let expected = project(&reply, members, &cancelled).unwrap();

        let mut scratch = SnapshotScratch::default();
        let mut encoded = Vec::new();
        assert!(plan_and_encode_into(
            &reads,
            SnapshotLimits::default(),
            &mut scratch,
            &mut encoded
        ));
        let mut values_out = Vec::new();
        let mut rows_out = Vec::new();
        project_into(&reply, &scratch, &cancelled, &mut values_out, &mut rows_out).unwrap();
        assert_eq!(borrowed_rows(&reply, &values_out, &rows_out), expected);

        let mut borrowed_values = Vec::new();
        let mut borrowed_rows_out = Vec::new();
        project_borrowed(
            &reply,
            members,
            &cancelled,
            &mut borrowed_values,
            &mut borrowed_rows_out,
        )
        .unwrap();
        assert_eq!(
            borrowed_rows(&reply, &borrowed_values, &borrowed_rows_out),
            expected
        );
    }

    fn borrowed_rows(
        reply: &[u8],
        values: &[Option<Range<usize>>],
        rows: &[(usize, Range<usize>)],
    ) -> Vec<Projected> {
        rows.iter()
            .map(|(index, range)| Projected {
                index: *index,
                values: values[range.clone()]
                    .iter()
                    .map(|value| value.as_ref().map(|range| reply[range.clone()].to_vec()))
                    .collect(),
            })
            .collect()
    }

    #[test]
    fn all_projection_paths_cover_each_decode_tier_boundary() {
        for len in [0, 1, 17, 32, 33, 128, 129] {
            let wire_values = vec![Some(b"value".as_slice()); len];
            let reply = bulk_array(&wire_values);
            let expected = vec![Projected {
                index: 7,
                values: vec![Some(b"value".to_vec()); len],
            }];
            let members = [Member {
                index: 7,
                slots: (0..len).collect(),
            }];
            assert_eq!(project(&reply, &members, &[]).unwrap(), expected);

            let mut scratch = SnapshotScratch::default();
            scratch.slots.extend(0..len);
            scratch.members.push((7, 0..len));
            let mut values_out = Vec::new();
            let mut rows_out = Vec::new();
            project_into(&reply, &scratch, &[], &mut values_out, &mut rows_out).unwrap();
            assert_eq!(borrowed_rows(&reply, &values_out, &rows_out), expected);

            values_out.clear();
            rows_out.clear();
            project_borrowed(&reply, &members, &[], &mut values_out, &mut rows_out).unwrap();
            assert_eq!(borrowed_rows(&reply, &values_out, &rows_out), expected);
        }
    }

    #[test]
    fn offset_outputs_reuse_capacity_across_dropped_reply_buffers() {
        let member = [Member {
            index: 7,
            slots: vec![0],
        }];
        let mut scratch = SnapshotScratch::default();
        scratch.slots.push(0);
        scratch.members.push((7, 0..1));
        let mut values_out = Vec::new();
        let mut rows_out = Vec::new();

        let first_capacity = {
            let reply = bulk_array(&[Some(b"first")]);
            project_into(&reply, &scratch, &[], &mut values_out, &mut rows_out).unwrap();
            assert_eq!(
                borrowed_rows(&reply, &values_out, &rows_out),
                vec![Projected {
                    index: 7,
                    values: vec![Some(b"first".to_vec())],
                }]
            );
            (values_out.capacity(), rows_out.capacity())
        };

        let second_capacity = {
            let reply = bulk_array(&[Some(b"second value")]);
            project_borrowed(&reply, &member, &[], &mut values_out, &mut rows_out).unwrap();
            assert_eq!(
                borrowed_rows(&reply, &values_out, &rows_out),
                vec![Projected {
                    index: 7,
                    values: vec![Some(b"second value".to_vec())],
                }]
            );
            (values_out.capacity(), rows_out.capacity())
        };

        assert_eq!(first_capacity, second_capacity);
    }

    #[test]
    fn malformed_slot_clears_partial_and_previous_projection_outputs() {
        let reply = bulk_array(&[Some(b"value")]);

        let mut scratch = SnapshotScratch::default();
        scratch.slots.push(0);
        scratch.members.push((3, 0..1));
        let mut values_out = Vec::new();
        let mut rows_out = Vec::new();
        project_into(&reply, &scratch, &[], &mut values_out, &mut rows_out).unwrap();
        assert_eq!(
            borrowed_rows(&reply, &values_out, &rows_out),
            vec![Projected {
                index: 3,
                values: vec![Some(b"value".to_vec())],
            }]
        );
        scratch.slots.push(1);
        scratch.members.push((4, 1..2));
        assert_eq!(
            project_into(&reply, &scratch, &[], &mut values_out, &mut rows_out,),
            Err(SnapshotError::Malformed)
        );
        assert!(values_out.is_empty());
        assert!(rows_out.is_empty());

        let mut members = vec![Member {
            index: 3,
            slots: vec![0],
        }];
        values_out.clear();
        rows_out.clear();
        project_borrowed(&reply, &members, &[], &mut values_out, &mut rows_out).unwrap();
        assert_eq!(
            borrowed_rows(&reply, &values_out, &rows_out),
            vec![Projected {
                index: 3,
                values: vec![Some(b"value".to_vec())],
            }]
        );
        members.push(Member {
            index: 4,
            slots: vec![1],
        });
        assert_eq!(
            project_borrowed(&reply, &members, &[], &mut values_out, &mut rows_out,),
            Err(SnapshotError::Malformed)
        );
        assert!(values_out.is_empty());
        assert!(rows_out.is_empty());
    }

    #[test]
    fn scratch_encoding_matches_plan_for_short_and_staged_key_lengths() {
        let limits = SnapshotLimits::default();
        for len in [0, 1, 2, 3, 8, 9, 64, 232, 233, 300, 999, 1_000] {
            let key = vec![b'k'; len];
            let mut first = read(b"t1", b"unused");
            first.row_keys = vec![key.clone()];
            let mut second = read(b"t1", b"unused");
            second.row_keys = vec![key];
            let reads = [first, second];
            let planned = plan(&reads, limits);
            assert!(matches!(planned, Plan::Shared { .. }), "key length {len}");
            let expected = encode_shared(&planned).unwrap();
            let mut scratch = SnapshotScratch::default();
            let mut encoded = Vec::new();
            assert!(plan_and_encode_into(
                &reads,
                limits,
                &mut scratch,
                &mut encoded
            ));
            assert_eq!(encoded, expected, "key length {len}");
        }
    }

    fn assert_scratch_rejects(reads: &[SnapshotRead], limits: SnapshotLimits) {
        assert!(!matches!(plan(reads, limits), Plan::Shared { .. }));
        let mut scratch = SnapshotScratch::default();
        let mut encoded = Vec::new();
        assert!(!plan_and_encode_into(
            reads,
            limits,
            &mut scratch,
            &mut encoded
        ));
        assert!(encoded.is_empty());
        assert!(scratch.slots.is_empty());
        assert!(scratch.members.is_empty());
        assert!(scratch.key_refs.is_empty());
    }

    #[test]
    fn scratch_rejection_matches_shared_plan_eligibility() {
        let base = [read(b"t1", b"row-a"), read(b"t1", b"row-b")];
        assert_scratch_rejects(&base[..1], SnapshotLimits::default());

        let mut cancelled = base.clone();
        cancelled[0].cancelled = true;
        assert_scratch_rejects(&cancelled, SnapshotLimits::default());

        let mixed_isolation = [read(b"t1", b"row-a"), read(b"t2", b"row-b")];
        assert_scratch_rejects(&mixed_isolation, SnapshotLimits::default());

        let mut mixed_common = base.clone();
        mixed_common[1].common_keys[0] = b"other-common".to_vec();
        assert_scratch_rejects(&mixed_common, SnapshotLimits::default());

        assert_scratch_rejects(
            &base,
            SnapshotLimits {
                max_keys: 3,
                ..SnapshotLimits::default()
            },
        );
        assert_scratch_rejects(
            &base,
            SnapshotLimits {
                max_encoded: 1,
                ..SnapshotLimits::default()
            },
        );
        assert_scratch_rejects(
            &base,
            SnapshotLimits {
                max_reply: 1,
                ..SnapshotLimits::default()
            },
        );

        let mut small_budget = base;
        small_budget[0].reply_budget = 63;
        assert_scratch_rejects(
            &small_budget,
            SnapshotLimits {
                common_charge: 64,
                ..SnapshotLimits::default()
            },
        );
    }

    #[test]
    fn scratch_and_projection_buffers_retain_warm_capacities() {
        let reads = large_duplicate_reads();
        let limits = SnapshotLimits::default();
        let reply = {
            let planned = plan(&reads, limits);
            let Plan::Shared { keys, .. } = planned else {
                panic!("shared");
            };
            let values: Vec<Vec<u8>> = keys.iter().map(|_| b"value".to_vec()).collect();
            let slices: Vec<Option<&[u8]>> =
                values.iter().map(|value| Some(value.as_slice())).collect();
            bulk_array(&slices)
        };
        let mut scratch = SnapshotScratch::default();
        let mut encoded = Vec::new();
        assert!(plan_and_encode_into(
            &reads,
            limits,
            &mut scratch,
            &mut encoded
        ));
        let scratch_capacity = (
            scratch.slots.capacity(),
            scratch.members.capacity(),
            scratch.key_refs.capacity(),
            scratch.table.capacity(),
            encoded.capacity(),
        );
        let mut values_out = Vec::new();
        let mut rows_out = Vec::new();
        project_into(&reply, &scratch, &[], &mut values_out, &mut rows_out).unwrap();
        let projection_capacity = (values_out.capacity(), rows_out.capacity());

        assert!(plan_and_encode_into(
            &reads,
            limits,
            &mut scratch,
            &mut encoded
        ));
        project_into(&reply, &scratch, &[], &mut values_out, &mut rows_out).unwrap();
        assert_eq!(
            scratch_capacity,
            (
                scratch.slots.capacity(),
                scratch.members.capacity(),
                scratch.key_refs.capacity(),
                scratch.table.capacity(),
                encoded.capacity(),
            )
        );
        assert_eq!(
            projection_capacity,
            (values_out.capacity(), rows_out.capacity())
        );
    }
}
