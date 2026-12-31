use std::collections::VecDeque;

/// A FIFO for an already bounded stream. A single outstanding item stays
/// inline. Once a stream pipelines items, use a deque for constant-time
/// removal and for returning partially consumed data to the head.
///
/// The caller still enforces the stream's byte and operation limits.
#[derive(Debug)]
pub struct StreamQueue<T>(Storage<T>);

#[derive(Debug)]
enum Storage<T> {
    Inline(Option<T>),
    Burst(VecDeque<T>),
}

impl<T> Default for StreamQueue<T> {
    fn default() -> Self {
        Self(Storage::Inline(None))
    }
}

impl<T> StreamQueue<T> {
    /// Number of queued items.
    pub fn len(&self) -> usize {
        match &self.0 {
            Storage::Inline(value) => usize::from(value.is_some()),
            Storage::Burst(queue) => queue.len(),
        }
    }

    /// Whether this queue has no items.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Visit items in delivery order.
    pub fn iter(&self) -> impl DoubleEndedIterator<Item = &T> {
        let (head, tail) = match &self.0 {
            Storage::Inline(value) => (value.as_slice(), &[][..]),
            Storage::Burst(queue) => queue.as_slices(),
        };
        head.iter().chain(tail)
    }

    /// The next item for delivery.
    pub fn front(&self) -> Option<&T> {
        self.iter().next()
    }

    /// The last item in delivery order.
    pub fn back(&self) -> Option<&T> {
        self.iter().next_back()
    }

    /// Mutate the last item, for example to coalesce adjacent DATA.
    pub fn back_mut(&mut self) -> Option<&mut T> {
        match &mut self.0 {
            Storage::Inline(value) => value.as_mut(),
            Storage::Burst(queue) => queue.back_mut(),
        }
    }

    /// Add an item at the end.
    pub fn push_back(&mut self, item: T) {
        self.push(item, VecDeque::push_back);
    }

    /// Return undelivered data to the head.
    pub fn push_front(&mut self, item: T) {
        self.push(item, VecDeque::push_front);
    }

    fn push(&mut self, item: T, insert: impl FnOnce(&mut VecDeque<T>, T)) {
        match &mut self.0 {
            Storage::Burst(queue) => insert(queue, item),
            Storage::Inline(slot) => {
                let Some(first) = slot.take() else {
                    *slot = Some(item);
                    return;
                };
                let mut queue = VecDeque::with_capacity(4);
                queue.push_back(first);
                insert(&mut queue, item);
                self.0 = Storage::Burst(queue);
            }
        }
    }

    /// Take the next item. Reuse a short pipeline's allocation, but
    /// release a long backlog's storage when the stream catches up.
    pub fn pop_front(&mut self) -> Option<T> {
        match &mut self.0 {
            Storage::Inline(value) => value.take(),
            Storage::Burst(queue) => {
                let item = queue.pop_front();
                // Reuse up to one default writer batch of slots. Tiny
                // frames can otherwise leave a much larger ring behind.
                if queue.is_empty() && queue.capacity() > 128 {
                    self.clear();
                }
                item
            }
        }
    }

    /// Take the next item only when it satisfies the predicate.
    pub fn pop_front_if(&mut self, predicate: impl FnOnce(&T) -> bool) -> Option<T> {
        if self.front().is_some_and(predicate) {
            self.pop_front()
        } else {
            None
        }
    }

    /// Return all items in delivery order. Dropping the iterator also
    /// drops items still waiting for a reply.
    pub fn drain(&mut self) -> impl Iterator<Item = T> + use<T> {
        let mut items = std::mem::take(self);
        std::iter::from_fn(move || items.pop_front())
    }

    /// Discard all items and any backing allocation.
    pub fn clear(&mut self) {
        *self = Self::default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_entry_needs_no_deque_and_a_pipeline_reuses_its_slots() {
        let mut items = StreamQueue::default();
        for i in 0..256 {
            items.push_back(i);
            assert!(matches!(items.0, Storage::Inline(Some(_))));
            assert_eq!(items.pop_front(), Some(i));
        }
        for i in 0..32 {
            items.push_back(i);
        }
        for i in 0..32 {
            assert_eq!(items.pop_front(), Some(i));
        }
        assert!(matches!(&items.0, Storage::Burst(values) if values.capacity() >= 32));
        for i in 0_u32..1024 {
            items.push_back(i);
        }
        for i in 0_u32..1024 {
            assert_eq!(items.pop_front(), Some(i));
        }
        assert!(matches!(items.0, Storage::Inline(None)));
    }

    #[test]
    fn retries_coalescing_and_wrap_follow_deque_order() {
        let mut items = StreamQueue::default();
        let mut expected = VecDeque::new();
        for i in 0_u32..1024 {
            if i % 7 == 0 {
                items.push_front(i);
                expected.push_front(i);
            } else {
                items.push_back(i);
                expected.push_back(i);
            }
            if i % 5 == 0 {
                *items.back_mut().unwrap() += 1;
                *expected.back_mut().unwrap() += 1;
            }
            assert_eq!(items.front(), expected.front());
            assert_eq!(items.back(), expected.back());
            assert_eq!(items.pop_front_if(|_| false), None);
            if !i.is_multiple_of(11_u32) || items.len() > 16 {
                assert_eq!(items.pop_front_if(|_| true), expected.pop_front());
            }
            assert!(items.iter().eq(&expected));
        }
        assert!(items.drain().eq(expected));
        assert!(items.is_empty());
    }

    #[test]
    fn cancelling_a_drain_releases_the_rest_without_borrowing_new_items() {
        use std::rc::Rc;
        let token = Rc::new(());
        let mut items = StreamQueue::default();
        items.push_front(Rc::clone(&token));
        items.push_front(Rc::clone(&token));
        let mut drain = items.drain();
        assert!(items.is_empty());
        items.push_back(Rc::clone(&token));
        drop(drain.next());
        drop(drain);
        assert_eq!(Rc::strong_count(&token), 2);
        items.clear();
        assert_eq!(Rc::strong_count(&token), 1);
    }
}
