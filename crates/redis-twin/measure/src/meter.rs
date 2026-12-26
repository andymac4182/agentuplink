//! The instrumented and uninstrumented builds are different executables.
use std::time::Instant;

#[cfg(not(feature = "cpu"))]
mod heap {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

    static ALLOC: AtomicU64 = AtomicU64::new(0);
    static REALLOC: AtomicU64 = AtomicU64::new(0);
    static REQUESTED: AtomicU64 = AtomicU64::new(0);
    static LIVE: AtomicU64 = AtomicU64::new(0);

    pub fn snapshot() -> [u64; 4] {
        [
            ALLOC.load(Relaxed),
            REALLOC.load(Relaxed),
            REQUESTED.load(Relaxed),
            LIVE.load(Relaxed),
        ]
    }

    fn record(ptr: *mut u8, size: usize) -> *mut u8 {
        if !ptr.is_null() {
            ALLOC.fetch_add(1, Relaxed);
            REQUESTED.fetch_add(size as u64, Relaxed);
            LIVE.fetch_add(size as u64, Relaxed);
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
            LIVE.fetch_sub(layout.size() as u64, Relaxed);
            unsafe { System.dealloc(ptr, layout) }
        }
        unsafe fn realloc(&self, ptr: *mut u8, old: Layout, size: usize) -> *mut u8 {
            let p = unsafe { System.realloc(ptr, old, size) };
            if !p.is_null() {
                REALLOC.fetch_add(1, Relaxed);
                REQUESTED.fetch_add(size as u64, Relaxed);
                LIVE.fetch_add((size as u64).wrapping_sub(old.size() as u64), Relaxed);
            }
            p
        }
    }
}

#[cfg(feature = "cpu")]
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

#[derive(Clone, Copy)]
pub struct Start {
    when: Instant,
    #[cfg(feature = "cpu")]
    ins: u64,
    #[cfg(not(feature = "cpu"))]
    counters: [u64; 4],
}

impl Start {
    pub fn now() -> Self {
        Self {
            when: Instant::now(),
            #[cfg(feature = "cpu")]
            ins: instructions(),
            #[cfg(not(feature = "cpu"))]
            counters: heap::snapshot(),
        }
    }
    pub fn finish(self) -> Sample {
        #[cfg(feature = "cpu")]
        let values = {
            let ins = instructions()
                .checked_sub(self.ins)
                .expect("counter decreased");
            assert!(ins > 0, "instruction counter did not advance");
            [0, 0, 0, 0, ins]
        };
        #[cfg(not(feature = "cpu"))]
        let values = {
            let current = heap::snapshot();
            let c = self.counters;
            [
                current[0] - c[0],
                current[1] - c[1],
                current[2] - c[2],
                current[3].saturating_sub(c[3]),
                0,
            ]
        };
        Sample {
            values,
            ns: self.when.elapsed().as_nanos() as u64,
        }
    }
}

pub struct Sample {
    values: [u64; 5],
    ns: u64,
}

impl Sample {
    /// Total separately measured windows, excluding work done between windows.
    pub fn group(n: usize, mut measure: impl FnMut() -> Self) -> Self {
        let mut total = Self {
            values: [0; 5],
            ns: 0,
        };
        for _ in 0..n {
            let sample = measure();
            for (v, delta) in total.values.iter_mut().zip(sample.values) {
                *v += delta;
            }
            total.ns += sample.ns;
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
        for (j, name) in [
            "alloc_op",
            "realloc_op",
            "bytes_op",
            "live_bytes_op",
            "instructions_op",
        ]
        .iter()
        .enumerate()
        {
            if CPU != (j == 4) {
                continue;
            }
            let mut totals = samples.each_ref().map(|s| s.values[j]);
            totals.sort_unstable();
            let median_total = totals[N / 2];
            fields[j] = format!("{:.6}", median_total as f64 / count as f64);
            if let Some(Limit(a, r, b, l, i)) = limit {
                let budget = [a, r, b, l, i][j];
                // The CSV stays comparable across runs. A zero heap limit,
                // even on one field of a mixed rule, applies to every repeat.
                let strict = !CPU && budget == 0;
                let checked = if strict { totals[N - 1] } else { median_total };
                if u128::from(checked) > u128::from(budget) * (count / units) as u128 {
                    self.failures += 1;
                    verdict = "fail";
                    let detail = if strict {
                        let repeat =
                            samples.iter().position(|s| s.values[j] == checked).unwrap() + 1;
                        format!(
                            " (repeat {repeat}/{N}, total={checked}, median={})",
                            fields[j]
                        )
                    } else {
                        String::new()
                    };
                    eprintln!(
                        "OVER BUDGET {driver}/{case}/{size} {name}={:.6} > {:.6} per {unit}{detail}",
                        checked as f64 / count as f64,
                        budget as f64 / units as f64
                    );
                }
            }
        }
        let mode = if CPU { "cpu" } else { "alloc" };
        let ns = median(|s| s.ns) as f64 / count as f64;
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
