//! Deadline order and arrival order are usually identical. Keep a FIFO of live
//! timers and a binary heap only for entries arriving earlier than a previous
//! deadline. The next expiry is the earlier of the FIFO head and heap root.
//! Every normal deadline is at least as late as everything inserted before it.
//!
//! Handles remain valid until remove(). Disarming an already dispatched call
//! wakes its caller but keeps the reply slot until its wire response is read.
//! Completed timers never leave stale heap entries behind.
use tokio::time::Instant;

const NONE: usize = usize::MAX;
const DISARMED: usize = NONE - 1;

struct Entry<T> {
    value: Option<T>,
    at: Instant,
    before: usize,
    after: usize,
    heap_pos: usize,
}

pub(crate) struct Deadlines<T> {
    slots: Vec<Entry<T>>,
    free: usize,
    head: usize,
    tail: usize,
    latest: Option<Instant>,
    early: Vec<u32>,
}

impl<T> Deadlines<T> {
    pub fn new() -> Self {
        Self {
            slots: Vec::new(),
            free: NONE,
            head: NONE,
            tail: NONE,
            latest: None,
            early: Vec::new(),
        }
    }

    // Only the driver mutates the index. A publish or commit reserves this
    // handle when its CAS succeeds and immediately follows with push().
    pub fn vacant(&self) -> usize {
        if self.free == NONE {
            self.slots.len()
        } else {
            self.free
        }
    }

    pub fn present(&self, id: usize) -> Option<&T> {
        self.slots.get(id)?.value.as_ref()
    }

    pub fn push(&mut self, at: Instant, value: T) -> usize {
        let early = self.latest.is_some_and(|latest| at < latest);
        let entry = Entry {
            value: Some(value),
            at,
            before: self.tail,
            after: NONE,
            heap_pos: if early { self.early.len() } else { NONE },
        };
        let id = if self.free == NONE {
            self.slots.push(entry);
            self.slots.len() - 1
        } else {
            let id = self.free;
            self.free = self.slots[id].after;
            self.slots[id] = entry;
            id
        };
        if self.tail != NONE {
            self.slots[self.tail].after = id;
        } else {
            self.head = id;
        }
        self.tail = id;
        if early {
            let index = u32::try_from(id).expect("bounded deadline slot");
            // Allocate only on disorder. Eight IDs take the same 32 bytes
            // as the first four native-width IDs on a 64-bit host.
            if self.early.capacity() == 0 {
                self.early.reserve_exact(8);
            }
            self.early.push(index);
            self.fix(self.early.len() - 1);
        } else {
            self.latest = Some(at);
        }
        id
    }

    pub fn front(&self) -> Option<usize> {
        (self.head != NONE).then_some(self.head)
    }

    pub fn get(&self, id: usize) -> &T {
        self.slots[id].value.as_ref().expect("live slot")
    }

    pub fn at(&self, id: usize) -> Instant {
        self.slots[id].at
    }

    pub fn get_mut(&mut self, id: usize) -> &mut T {
        self.slots[id].value.as_mut().expect("live slot")
    }

    fn first(&self) -> Option<usize> {
        let head = self.front()?;
        if let Some(&id) = self.early.first()
            && self.slots[id as usize].at < self.slots[head].at
        {
            return Some(id as usize);
        }
        Some(head)
    }

    pub fn next(&self) -> Option<Instant> {
        self.first().map(|id| self.slots[id].at)
    }

    pub fn due(&self, now: Instant) -> Option<usize> {
        self.first().filter(|&id| self.slots[id].at <= now)
    }

    pub fn remove(&mut self, id: usize) -> T {
        self.disarm(id);
        let slot = &mut self.slots[id];
        slot.after = self.free;
        self.free = id;
        slot.value.take().expect("live slot")
    }

    pub fn disarm(&mut self, id: usize) {
        let slot = &self.slots[id];
        let (before, after, pos) = (slot.before, slot.after, slot.heap_pos);
        if pos == DISARMED {
            return;
        }
        self.slots[id].heap_pos = DISARMED;
        if before != NONE {
            self.slots[before].after = after;
        } else {
            self.head = after;
        }
        if after != NONE {
            self.slots[after].before = before;
        } else {
            self.tail = before;
            if before == NONE {
                self.latest = None;
            } else if self.slots[before].heap_pos == NONE {
                // A surviving FIFO deadline covers every entry before it.
                // An early heap entry cannot provide that upper bound.
                self.latest = Some(self.slots[before].at);
            }
        }
        if pos != NONE {
            self.early.swap_remove(pos);
            if pos < self.early.len() {
                self.fix(pos);
            }
        }
    }

    // Restore a min-heap after insertion or indexed removal. Only one path
    // changes. The reverse index makes arbitrary completion O(log n).
    fn fix(&mut self, mut pos: usize) {
        let heap = self.early.as_mut_slice();
        let id = heap[pos];
        let at = self.slots[id as usize].at;
        while pos != 0 {
            let parent = (pos - 1) / 2;
            let above = heap[parent];
            if self.slots[above as usize].at <= at {
                break;
            }
            heap[pos] = above;
            self.slots[above as usize].heap_pos = pos;
            pos = parent;
        }
        while 2 * pos + 1 < heap.len() {
            let mut child = 2 * pos + 1;
            if child + 1 < heap.len()
                && self.slots[heap[child + 1] as usize].at < self.slots[heap[child] as usize].at
            {
                child += 1;
            }
            let below = heap[child];
            if self.slots[below as usize].at >= at {
                break;
            }
            heap[pos] = below;
            self.slots[below as usize].heap_pos = pos;
            pos = child;
        }
        heap[pos] = id;
        self.slots[id as usize].heap_pos = pos;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{collections::VecDeque, time::Duration};

    #[test]
    fn ordered_deadlines_reuse_slots_without_a_heap() {
        let start = Instant::now();
        let mut timers = Deadlines::new();
        for _ in 0..100 {
            for n in 0..64 {
                timers.push(start + Duration::from_millis(n), n);
            }
            assert_eq!(timers.slots.len(), 64);
            assert_eq!(timers.early.len(), 0);
            assert_eq!(timers.early.capacity(), 0);
            for n in 0..64 {
                let id = timers.front().unwrap();
                assert_eq!(timers.next(), Some(start + Duration::from_millis(n)));
                assert_eq!(timers.remove(id), n);
            }
        }
    }

    #[test]
    fn cancelling_the_latest_deadline_restores_ordered_insertion() {
        let start = Instant::now();
        let mut timers = Deadlines::new();
        let first = timers.push(start, 0);
        let cancelled = timers.push(start + Duration::from_secs(60), 99);
        timers.disarm(cancelled);
        // A dispatched caller has gone away, but its wire reply is still due.
        assert_eq!(*timers.get(cancelled), 99);
        for n in 1..=64 {
            timers.push(start + Duration::from_millis(n), n);
        }
        assert_eq!(timers.early.len(), 0);
        assert_eq!(timers.early.capacity(), 0);
        assert_eq!(timers.remove(first), 0);
        assert_eq!(timers.remove(cancelled), 99);
        for n in 1..=64 {
            let id = timers.front().unwrap();
            assert_eq!(timers.next(), Some(start + Duration::from_millis(n)));
            assert_eq!(timers.remove(id), n);
        }
        assert_eq!(timers.next(), None);
        let reused = timers.push(start, 100);
        assert_eq!(timers.remove(reused), 100);
        assert_eq!(timers.early.len(), 0);
        assert_eq!(timers.early.capacity(), 0);
    }

    #[test]
    fn an_early_predecessor_must_not_hide_another_early_deadline() {
        let start = Instant::now();
        let mut timers = Deadlines::new();
        let first = timers.push(start + Duration::from_millis(100), 1);
        let early = timers.push(start + Duration::from_millis(5), 2);
        let tail = timers.push(start + Duration::from_secs(20), 3);
        assert_eq!(timers.remove(tail), 3);
        let at = start + Duration::from_millis(7);
        let next = timers.push(at, 4);
        assert_eq!(timers.remove(early), 2);
        assert_eq!(timers.due(at), Some(next));
        assert_eq!(timers.remove(next), 4);
        assert_eq!(timers.due(at), None);
        assert_eq!(timers.remove(first), 1);
        assert_eq!(timers.next(), None);
    }

    #[test]
    fn early_deadlines_cross_eight_and_keep_their_positions() {
        let start = Instant::now();
        let mut timers = Deadlines::new();
        let head = timers.push(start + Duration::from_secs(1), 0);
        assert_eq!(timers.early.len(), 0);
        assert_eq!(timers.early.capacity(), 0);
        let mut ids = [0; 10];
        for n in (2..=9).rev() {
            let at = start + Duration::from_millis(n as u64);
            ids[n] = timers.push(at, n);
            assert_eq!(timers.front(), Some(head));
            assert_eq!(timers.next(), Some(at));
            assert_eq!(timers.early.capacity(), 8);
        }
        assert_eq!(timers.early.len(), 8);
        timers.disarm(ids[4]);
        assert_eq!(*timers.get(ids[4]), 4);
        assert_eq!(timers.early.len(), 7);
        assert_eq!(timers.remove(ids[4]), 4);
        let reused = timers.push(start + Duration::from_millis(4), 4);
        assert_eq!(reused, ids[4]);
        assert_eq!(timers.early.capacity(), 8);
        ids[1] = timers.push(start + Duration::from_millis(1), 1);
        assert_eq!(timers.early.len(), 9);
        assert!(timers.early.capacity() >= 9);
        let allocated = timers.early.capacity();
        for (n, id) in ids.into_iter().enumerate().skip(1) {
            let at = start + Duration::from_millis(n as u64);
            assert_eq!(timers.front(), Some(head));
            assert_eq!(timers.due(at), Some(id));
            assert_eq!(timers.remove(id), n);
        }
        assert_eq!(timers.remove(head), 0);
        assert_eq!(timers.next(), None);
        assert_eq!(timers.early.len(), 0);
        assert_eq!(timers.early.capacity(), allocated);
    }

    #[test]
    fn heap_preserves_slot_ids_above_u16_and_after_reuse() {
        let start = Instant::now();
        let mut timers = Deadlines::new();
        let later = start + Duration::from_secs(1);
        let high = usize::from(u16::MAX) + 1;
        for n in 0..high {
            assert_eq!(timers.push(later, n), n);
        }
        assert_eq!(timers.early.capacity(), 0);
        let id = timers.push(start, high);
        assert_eq!(id, high);
        assert_eq!(timers.due(start), Some(high));
        assert_eq!(timers.remove(id), high);
        assert_eq!(timers.push(start, high + 1), id);
        assert_eq!(timers.due(start), Some(high));
        assert_eq!(timers.remove(id), high + 1);
        assert_eq!(timers.front(), Some(0));
        assert_eq!(timers.due(start), None);
    }

    #[test]
    fn mixed_fifo_completion_and_arbitrary_expiration_match_a_reference() {
        let start = Instant::now();
        let mut timers = Deadlines::new();
        let mut ordered = VecDeque::new();
        let mut seed = 77u64;
        for round in 0..20000 {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            if ordered.is_empty() || (ordered.len() < 100 && (seed >> 48) % 5 < 3) {
                let at = start + Duration::from_millis((seed >> 16) % 71);
                ordered.push_back((timers.push(at, round), at, round));
            } else if seed & 1 == 0 {
                let id = timers.front().unwrap();
                let (expected, _, value) = ordered.pop_front().unwrap();
                assert_eq!(id, expected);
                assert_eq!(timers.remove(id), value);
            } else {
                let now = timers.next().unwrap();
                let id = timers.due(now).unwrap();
                let index = ordered.iter().position(|&(key, _, _)| key == id).unwrap();
                let (_, at, value) = ordered.remove(index).unwrap();
                assert_eq!(now, at);
                timers.disarm(id);
                assert_eq!(timers.remove(id), value);
            }
            assert_eq!(timers.next(), ordered.iter().map(|&(_, at, _)| at).min());
            assert!(timers.early.len() <= ordered.len());
            assert!(timers.slots.len() <= 100);
        }
    }
}
