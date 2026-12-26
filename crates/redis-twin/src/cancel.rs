//! The two low bits of a handoff state indicate dispatch and withdrawal.
//! Higher bits identify the indexed timer currently owning that request.
//! Cancellation before indexing loses the driver's CAS. Cancellation after
//! indexing sets a coalesced hint. Hints never authorize removal by themselves.
use atomic_waker::AtomicWaker;
use std::{
    sync::{
        OnceLock,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::Context,
};

const WIDTH: usize = usize::BITS as usize;

pub(crate) struct Cancellations {
    words: OnceLock<Box<[AtomicUsize]>>,
    count: usize,
    pending: AtomicBool,
    driver: AtomicWaker,
}

impl Cancellations {
    pub fn new(cap: usize) -> Self {
        Self {
            words: OnceLock::new(),
            count: (cap * 2).div_ceil(WIDTH),
            pending: AtomicBool::new(false),
            driver: AtomicWaker::new(),
        }
    }

    pub fn mark(&self, id: usize, sent: bool) {
        let words = self
            .words
            .get_or_init(|| (0..self.count).map(|_| AtomicUsize::new(0)).collect());
        let bit = 2 * id + usize::from(sent);
        words[bit / WIDTH].fetch_or(1 << (bit % WIDTH), Ordering::Release);
        if !self.pending.swap(true, Ordering::AcqRel) {
            self.driver.wake();
        }
    }

    // Recheck after registration to cover cancellation between the driver's
    // last drain and the point where it would otherwise go to sleep.
    pub fn arm(&self, cx: &Context<'_>) -> bool {
        self.driver.register(cx.waker());
        self.pending.load(Ordering::Acquire)
    }

    pub fn close(&self) {
        self.driver.take();
    }

    pub fn drain(&self, mut visit: impl FnMut(usize, bool)) {
        if !self.pending.load(Ordering::Acquire) {
            return;
        }
        self.pending.swap(false, Ordering::AcqRel);
        let words = self.words.get().expect("cancellation published");
        for (i, word) in words.iter().enumerate() {
            if word.load(Ordering::Acquire) == 0 {
                continue;
            }
            let mut hints = word.swap(0, Ordering::AcqRel);
            while hints != 0 {
                let bit = i * WIDTH + hints.trailing_zeros() as usize;
                hints &= hints - 1;
                visit(bit / 2, bit & 1 != 0);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        sync::Arc,
        task::{Wake, Waker},
    };

    struct Count(AtomicUsize);

    impl Wake for Count {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[test]
    fn one_wake_for_a_burst_and_recheck_before_sleep() {
        let set = Cancellations::new(385);
        let count = Arc::new(Count(AtomicUsize::new(0)));
        let waker = Waker::from(count.clone());
        let cx = Context::from_waker(&waker);
        assert!(!set.arm(&cx));
        for _ in 0..10 {
            set.mark(0, true);
            set.mark(0, false);
            set.mark(384, false);
        }
        assert_eq!(count.0.load(Ordering::Relaxed), 1);
        let mut seen = Vec::new();
        set.drain(|id, sent| seen.push((id, sent)));
        assert_eq!(seen, [(0, false), (0, true), (384, false)]);
        set.mark(7, true);
        assert!(set.arm(&cx));
        set.drain(|id, sent| assert_eq!((id, sent), (7, true)));
        assert!(!set.arm(&cx));
    }
}
