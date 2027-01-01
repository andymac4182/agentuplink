//! The instrumented and uninstrumented builds are different executables.
use std::time::Instant;

#[path = "budget_policy.rs"]
pub(super) mod budget_policy;

#[cfg(not(feature = "cpu"))]
mod heap {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::sync::atomic::{AtomicU64, Ordering};

    static ALLOC: AtomicU64 = AtomicU64::new(0);
    static REALLOC: AtomicU64 = AtomicU64::new(0);
    static REQUESTED: AtomicU64 = AtomicU64::new(0);
    static LIVE: AtomicU64 = AtomicU64::new(0);
    #[cfg(feature = "peak-allocation")]
    static PEAK: AtomicU64 = AtomicU64::new(0);

    pub fn snapshot() -> [u64; 5] {
        #[cfg(feature = "peak-allocation")]
        let peak = PEAK.load(Ordering::Relaxed);
        #[cfg(not(feature = "peak-allocation"))]
        let peak = 0;
        [
            ALLOC.load(Ordering::Relaxed),
            REALLOC.load(Ordering::Relaxed),
            REQUESTED.load(Ordering::Relaxed),
            LIVE.load(Ordering::Relaxed),
            peak,
        ]
    }

    #[cfg(feature = "peak-allocation")]
    pub fn start_peak(live: u64) {
        PEAK.store(live, Ordering::Relaxed);
    }

    #[cfg(not(feature = "peak-allocation"))]
    fn observe_peak(_: u64) {}

    #[cfg(feature = "peak-allocation")]
    fn observe_peak(live: u64) {
        let mut peak = PEAK.load(Ordering::Relaxed);
        while live > peak {
            match PEAK.compare_exchange_weak(peak, live, Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => break,
                Err(observed) => peak = observed,
            }
        }
    }

    fn record(ptr: *mut u8, size: usize) -> *mut u8 {
        if !ptr.is_null() {
            ALLOC.fetch_add(1, Ordering::Relaxed);
            REQUESTED.fetch_add(size as u64, Ordering::Relaxed);
            let live = LIVE.fetch_add(size as u64, Ordering::Relaxed) + size as u64;
            observe_peak(live);
        }
        ptr
    }

    struct Instrumented;
    #[global_allocator]
    static SYSTEM: Instrumented = Instrumented;

    // SAFETY: each operation forwards the original pointer, layout and size
    // unchanged. Accounting uses atomics only, once the request succeeds.
    unsafe impl GlobalAlloc for Instrumented {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            record(unsafe { System.alloc(layout) }, layout.size())
        }
        unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
            record(unsafe { System.alloc_zeroed(layout) }, layout.size())
        }
        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            LIVE.fetch_sub(layout.size() as u64, Ordering::Relaxed);
            unsafe { System.dealloc(ptr, layout) }
        }
        unsafe fn realloc(&self, ptr: *mut u8, old: Layout, size: usize) -> *mut u8 {
            let p = unsafe { System.realloc(ptr, old, size) };
            if !p.is_null() {
                REALLOC.fetch_add(1, Ordering::Relaxed);
                REQUESTED.fetch_add(size as u64, Ordering::Relaxed);
                let new_live = if size >= old.size() {
                    LIVE.fetch_add((size - old.size()) as u64, Ordering::Relaxed)
                        + (size - old.size()) as u64
                } else {
                    LIVE.fetch_sub((old.size() - size) as u64, Ordering::Relaxed)
                        - (old.size() - size) as u64
                };
                observe_peak(new_live);
            }
            p
        }
    }
}

#[cfg(all(feature = "cpu", target_os = "macos"))]
fn instructions() -> u64 {
    unsafe extern "C" {
        fn measured_counts(dst: *mut u64) -> i32;
    }
    let mut values = [0; 2];
    // SAFETY: counts.c writes two u64 values and retains no pointer.
    assert_eq!(
        unsafe { measured_counts(values.as_mut_ptr()) },
        0,
        "proc_pid_rusage failed"
    );
    assert!(values[0] > 0, "no retired instruction counter on this host");
    values[0]
}

#[cfg(all(feature = "cpu", not(target_os = "macos")))]
fn instructions() -> u64 {
    0
}

#[derive(Clone, Copy)]
pub struct Start {
    when: Instant,
    #[cfg(feature = "cpu")]
    ins: u64,
    #[cfg(not(feature = "cpu"))]
    counters: [u64; 5],
}

impl Start {
    pub fn now() -> Self {
        Self {
            when: Instant::now(),
            #[cfg(feature = "cpu")]
            ins: instructions(),
            #[cfg(not(feature = "cpu"))]
            counters: {
                let counters = heap::snapshot();
                #[cfg(feature = "peak-allocation")]
                heap::start_peak(counters[3]);
                counters
            },
        }
    }
    pub fn finish(self) -> Sample {
        #[cfg(feature = "cpu")]
        let (values, net_live, peak_extra_live) = {
            let ins = instructions()
                .checked_sub(self.ins)
                .expect("counter decreased");
            assert!(ins > 0, "instruction counter did not advance");
            ([0, 0, 0, 0, ins], 0_i128, 0)
        };
        #[cfg(not(feature = "cpu"))]
        let (values, net_live, peak_extra_live) = {
            let current = heap::snapshot();
            let c = self.counters;
            (
                [
                    current[0] - c[0],
                    current[1] - c[1],
                    current[2] - c[2],
                    current[3].saturating_sub(c[3]),
                    0,
                ],
                i128::from(current[3]) - i128::from(c[3]),
                current[4].saturating_sub(c[3]),
            )
        };
        Sample {
            values,
            net_live,
            peak_extra_live,
            ns: self.when.elapsed().as_nanos() as u64,
        }
    }
}

pub struct Sample {
    values: [u64; 5],
    net_live: i128,
    peak_extra_live: u64,
    ns: u64,
}

impl Sample {
    pub fn instructions(&self) -> u64 {
        self.values[4]
    }

    pub fn allocations(&self) -> u64 {
        self.values[0]
    }

    pub fn reallocations(&self) -> u64 {
        self.values[1]
    }

    pub fn requested_bytes(&self) -> u64 {
        self.values[2]
    }

    // Grouped CSV windows sum positive growth. A later free in a different
    // window must not cancel an earlier retained allocation.
    fn positive_live_bytes(&self) -> u64 {
        self.values[3]
    }

    pub fn net_live_bytes(&self) -> i128 {
        self.net_live
    }

    /// Largest additional outstanding requested heap space above the window's
    /// starting live baseline. This is independent of the ending net delta.
    pub fn peak_extra_live_bytes(&self) -> u64 {
        self.peak_extra_live
    }

    pub fn elapsed_ns(&self) -> u64 {
        self.ns
    }
}

impl Sample {
    /// Total separately measured windows, excluding work done between windows.
    pub fn group(n: usize, mut measure: impl FnMut() -> Self) -> Self {
        let mut total = Self {
            values: [0; 5],
            net_live: 0,
            peak_extra_live: 0,
            ns: 0,
        };
        for _ in 0..n {
            let sample = measure();
            for (v, delta) in total.values.iter_mut().zip(sample.values) {
                *v += delta;
            }
            total.net_live += sample.net_live_bytes();
            total.peak_extra_live = total.peak_extra_live.max(sample.peak_extra_live_bytes());
            total.ns += sample.elapsed_ns();
        }
        total
    }
}

/// Per unit ceilings in the same order as the emitted CSV. Live bytes
/// measure only the positive change in outstanding requested heap space.
#[derive(Clone, Copy)]
pub struct Limit(pub u64, pub u64, pub u64, pub u64, pub u64);

pub struct Rule {
    limit: Option<Limit>,
    units: usize,
}

impl Rule {
    pub fn per_batch(limit: Option<Limit>, units: usize) -> Self {
        Self { limit, units }
    }
}

impl From<Option<Limit>> for Rule {
    fn from(limit: Option<Limit>) -> Self {
        Self { limit, units: 1 }
    }
}

pub struct Report {
    failures: usize,
    rows: usize,
}

pub const CPU: bool = cfg!(feature = "cpu");
pub const REPEATS: usize = if CPU { 5 } else { 3 };

impl Report {
    pub fn new() -> Self {
        println!(
            "driver,mode,case,size,unit,n,repeats,alloc_op,realloc_op,bytes_op,live_bytes_op,instructions_op,ns_op,verdict"
        );
        Self {
            failures: 0,
            rows: 0,
        }
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "Arguments follow the fixed CSV columns shared by every benchmark"
    )]
    pub fn row(
        &mut self,
        driver: &str,
        case: &str,
        size: usize,
        unit: &str,
        count: usize,
        rule: impl Into<Rule>,
        mut run: impl FnMut() -> Sample,
    ) {
        let samples: [Sample; REPEATS] = std::array::from_fn(|_| run());
        self.series(driver, case, size, unit, count, rule, samples);
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "Preserve the same CSV columns and limit checks for single-window diagnostics"
    )]
    pub(crate) fn series<const N: usize>(
        &mut self,
        driver: &str,
        case: &str,
        size: usize,
        unit: &str,
        count: usize,
        rule: impl Into<Rule>,
        samples: [Sample; N],
    ) {
        let Rule { limit, units } = rule.into();
        assert!(N > 0 && count != 0 && size != 0 && units != 0 && count.is_multiple_of(units));
        let median = |f: fn(&Sample) -> u64| {
            let mut values = samples.each_ref().map(f);
            values.sort_unstable();
            values[N / 2]
        };
        let mut fields: [String; 5] = std::array::from_fn(|_| String::new());
        let mut verdict = if limit.is_some() { "pass" } else { "reference" };
        type Column = (&'static str, fn(&Sample) -> u64);
        const COLUMNS: [Column; 5] = [
            ("alloc_op", Sample::allocations),
            ("realloc_op", Sample::reallocations),
            ("bytes_op", Sample::requested_bytes),
            ("live_bytes_op", Sample::positive_live_bytes),
            ("instructions_op", Sample::instructions),
        ];
        for (j, (name, read)) in COLUMNS.into_iter().enumerate() {
            if CPU != (j == 4) {
                continue;
            }
            let mut totals = samples.each_ref().map(read);
            totals.sort_unstable();
            if let Some(Limit(a, r, b, l, i)) = limit {
                let budget = [a, r, b, l, i][j];
                let decision =
                    budget_policy::check_sorted_totals(totals, budget, count, units, CPU);
                fields[j] = format!("{:.6}", decision.median_total as f64 / count as f64);
                if decision.exceeded {
                    self.failures += 1;
                    verdict = "fail";
                    let detail = if decision.strict_zero {
                        let repeat = samples
                            .iter()
                            .position(|s| read(s) == decision.checked_total)
                            .unwrap()
                            + 1;
                        format!(
                            " (repeat {repeat}/{N}, total={}, median={})",
                            decision.checked_total, fields[j]
                        )
                    } else {
                        String::new()
                    };
                    eprintln!(
                        "OVER BUDGET {driver}/{case}/{size} {name}={:.6} > {:.6} per {unit}{detail}",
                        decision.checked_total as f64 / count as f64,
                        budget as f64 / units as f64
                    );
                }
            } else {
                let median_total = totals[N / 2];
                fields[j] = format!("{:.6}", median_total as f64 / count as f64);
            }
        }
        let mode = if CPU { "cpu" } else { "alloc" };
        let ns = median(Sample::elapsed_ns) as f64 / count as f64;
        println!(
            "{driver},{mode},{case},{size},{unit},{count},{N},{},{ns:.3},{verdict}",
            fields.join(",")
        );
        self.rows += 1;
    }

    pub fn success(self) -> bool {
        self.rows != 0 && self.failures == 0
    }
}
