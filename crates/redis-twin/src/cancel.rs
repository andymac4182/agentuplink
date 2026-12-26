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
pub(crate) const POLL_BUDGET: usize = 256;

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

    // A nonzero return value is the first untouched word. The owner must
    // reschedule itself and resume there before sleeping. Marks made while
    // scanning set pending for a fresh pass, including any earlier words.
    #[inline]
    pub fn drain(&self, start: usize, left: &mut usize, visit: impl FnMut(usize, bool)) -> usize {
        if start == 0 && !self.pending.load(Ordering::Acquire) {
            return 0;
        }
        self.scan(start, left, visit)
    }

    #[cold]
    fn scan(&self, start: usize, left: &mut usize, mut visit: impl FnMut(usize, bool)) -> usize {
        if start == 0 {
            // Don't clear pending unless we can consume at least one word.
            if *left < WIDTH {
                *left = 0;
                return 0;
            }
            self.pending.swap(false, Ordering::AcqRel);
        }
        let words = self.words.get().expect("cancellation published");
        for (i, word) in words.iter().enumerate().skip(start) {
            // Take whole words so a concurrent mark never has to be merged
            // back into a partially drained bitmap. Bound sparse scans too.
            if *left < WIDTH {
                *left = 0;
                return i;
            }
            if word.load(Ordering::Acquire) == 0 {
                *left -= 1;
                continue;
            }
            let mut hints = word.swap(0, Ordering::AcqRel);
            while hints != 0 {
                let bit = i * WIDTH + hints.trailing_zeros() as usize;
                hints &= hints - 1;
                *left -= 1;
                visit(bit / 2, bit & 1 != 0);
            }
        }
        0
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
        let set = Cancellations::new(512);
        let count = Arc::new(Count(AtomicUsize::new(0)));
        let waker = Waker::from(count.clone());
        let cx = Context::from_waker(&waker);
        assert!(!set.arm(&cx));
        for _ in 0..10 {
            set.mark(0, true);
            set.mark(0, false);
            set.mark(384, false);
            set.mark(511, true);
        }
        assert_eq!(count.0.load(Ordering::Relaxed), 1);
        let mut seen = Vec::new();
        let mut left = POLL_BUDGET;
        assert_eq!(set.drain(0, &mut left, |id, sent| seen.push((id, sent))), 0);
        assert_eq!(seen, [(0, false), (0, true), (384, false), (511, true)]);
        set.mark(7, true);
        assert!(set.arm(&cx));
        assert_eq!(
            set.drain(0, &mut left, |id, sent| assert_eq!((id, sent), (7, true))),
            0
        );
        assert!(!set.arm(&cx));
    }

    #[test]
    fn bounded_scan_resumes_before_revisiting_new_marks_in_the_prefix() {
        let set = Cancellations::new(600);
        let cx = Context::from_waker(Waker::noop());
        for id in 0..600 {
            set.mark(id, false);
            set.mark(id, true);
        }
        let mut visits = [0_u8; 1200];
        let mut start = 0;
        for poll in 0..16 {
            let mut left = POLL_BUDGET;
            let mut count = 0;
            start = set.drain(start, &mut left, |id, sent| {
                visits[2 * id + usize::from(sent)] += 1;
                count += 1;
            });
            assert!(count <= POLL_BUDGET);
            if start != 0 {
                assert_eq!(left, 0);
            }
            if poll == 0 {
                assert_ne!(start, 0);
                set.mark(0, false);
                set.mark(599, true);
            }
            if start == 0 && !set.arm(&cx) {
                break;
            }
        }
        assert_eq!(start, 0);
        assert!(!set.arm(&cx));
        assert_eq!(visits[0], 2);
        assert!(visits[1..].iter().all(|&n| n == 1));
    }

    #[test]
    fn a_sparse_scan_yields_without_losing_the_last_word() {
        let last = WIDTH * POLL_BUDGET - 1;
        let set = Cancellations::new(last + 1);
        set.mark(last, true);
        let mut left = POLL_BUDGET;
        let mut start = set.drain(0, &mut left, |_, _| panic!("visited the tail too early"));
        assert_ne!(start, 0);
        let mut seen = 0;
        while start != 0 {
            let previous = start;
            left = POLL_BUDGET;
            start = set.drain(start, &mut left, |id, sent| {
                assert_eq!((id, sent), (last, true));
                seen += 1;
            });
            assert!(start == 0 || start > previous);
        }
        assert_eq!(seen, 1);
    }
}
