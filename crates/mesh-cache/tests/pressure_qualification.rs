#![cfg(feature = "disk")]

use mesh_test_support::qualification::{
    Counts, FixtureState, Load, RunMetadata, Scenario, ScenarioContext, ScenarioDescriptor,
    Verdict, run_scenario,
};
use meshmallow_cache::{
    admission::TierBudget,
    disk::{DiskError, DiskStore, DiskStoreConfig, IntegrityProvider, Sha256Integrity},
    memory::{AdmittedMemoryError, MemoryStore},
    store::Store,
};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use tempfile::TempDir;

const RECORD_HEADER_BYTES: usize = 68;
const TTL: Duration = Duration::from_secs(60);
const MINIMUM_FREE_BYTES: usize = 128;

#[test]
fn shared_memory_and_disk_pressure_emits_a_reproducible_report() {
    let parent = TempDir::new().unwrap();
    let scratch = parent.path().join("shared-cache-pressure");
    let metadata = RunMetadata {
        seed: 364,
        revision: checkout_revision(),
        toolchain: command_version("rustc", &["--version"]),
        features: vec!["all-features".to_owned()],
        environment: BTreeMap::from([
            ("os".to_owned(), std::env::consts::OS.to_owned()),
            ("arch".to_owned(), std::env::consts::ARCH.to_owned()),
            (
                "ci".to_owned(),
                std::env::var("CI").unwrap_or_else(|_| "false".to_owned()),
            ),
        ]),
    };
    let fixture_states = [
        FixtureState::available("bounded_temp_directory"),
        FixtureState::available("synthetic_free_space_probe"),
    ];
    let mut scenario = CachePressureScenario::default();
    let record = run_scenario(&mut scenario, &metadata, &fixture_states, &scratch);
    let evidence = scenario.evidence.take().expect("scenario ran");

    assert_eq!(
        record.verdict,
        Verdict::Passed,
        "{}; failed checks: {:?}",
        record.to_json_line(),
        evidence
            .checks
            .iter()
            .filter_map(|(check, passed)| (!passed).then_some(check))
            .collect::<Vec<_>>(),
    );
    assert!(record.cleanup.scratch_removed, "{}", record.to_json_line());
    assert!(record.load.offered > record.load.completed);
    assert!(evidence.disk_refused > 0);
    assert_eq!(evidence.control_refused, 0);
    assert_eq!(evidence.control_offered, 2);
    assert_eq!(evidence.control_admitted, 2);
    assert_eq!(
        evidence.disk_offered,
        evidence.disk_admitted + evidence.disk_refused
    );
    assert_eq!(
        evidence.memory_offered,
        evidence.memory_admitted + evidence.memory_refused
    );
    assert!(evidence.peak_memory_charged_bytes > 0);
    assert!(evidence.peak_memory_charged_entries > 0);
    assert!(evidence.peak_disk_charged_bytes > 0);
    assert!(evidence.peak_disk_charged_entries > 0);
    assert!(evidence.peak_pending_headroom_bytes > 0);
    assert!(evidence.peak_pending_headroom_reservations > 0);
    assert!(evidence.freed_memory_bytes > 0);
    assert!(evidence.freed_disk_bytes > 0);
    assert_eq!(evidence.disk_cancelled_after_admission, 1);
    assert!(evidence.disk_promotion_failures > 0);
    assert!(evidence.headroom_refusal_events > 0);
    assert!(record.cleanup.checks["scenario_scratch_has_no_staging_files"]);
    assert!(record.cleanup.checks["all_pending_reservations_released"]);
    assert!(record.evidence["headroom"].contains("floor=128"));
    assert!(record.evidence["headroom"].contains("minimum_observed=128"));
    assert!(record.evidence["accounting_scope"].contains("process RSS not measured"));
    println!("{}", record.to_json_line());
}

#[derive(Default)]
struct CachePressureScenario {
    evidence: Option<PressureEvidence>,
}

impl Scenario for CachePressureScenario {
    fn descriptor(&self) -> ScenarioDescriptor {
        ScenarioDescriptor::new(
            "shared-cache-pressure",
            Duration::from_secs(30),
            "store writes under application byte and entry budgets",
        )
        .requires("bounded_temp_directory")
        .requires("synthetic_free_space_probe")
    }

    fn setup(&mut self, context: &ScenarioContext) -> Result<(), String> {
        if !context.scratch_dir.is_dir() {
            return Err("qualification runner did not create its scratch directory".to_owned());
        }
        Ok(())
    }

    fn run(&mut self, context: &ScenarioContext) -> Result<Load, String> {
        let started = Instant::now();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_time()
            .build()
            .map_err(|error| error.to_string())?;
        let evidence = runtime.block_on(exercise_pressure(context))?;
        self.evidence = Some(evidence.clone());
        Ok(Load {
            offered: evidence.total_offered(),
            completed: evidence.total_completed(),
            concurrency: evidence.maximum_concurrency,
            duration_ms: started.elapsed().as_millis().min(u64::MAX as u128) as u64,
        })
    }

    fn check(&mut self, _context: &ScenarioContext, _load: &Load) -> Result<Counts, String> {
        let evidence = self
            .evidence
            .as_ref()
            .ok_or_else(|| "pressure evidence was not recorded".to_owned())?;
        let successes = evidence.checks.values().filter(|passed| **passed).count() as u64;
        let failures = evidence.checks.len() as u64 - successes;
        Ok(Counts {
            successes,
            failures,
        })
    }

    fn teardown(&mut self, _context: &ScenarioContext) -> Result<(), String> {
        Ok(())
    }

    fn cleanup_checks(&self) -> BTreeMap<String, bool> {
        self.evidence
            .as_ref()
            .map(|evidence| evidence.cleanup_checks.clone())
            .unwrap_or_default()
    }

    fn evidence(&self) -> BTreeMap<String, String> {
        self.evidence
            .as_ref()
            .map(PressureEvidence::report_fields)
            .unwrap_or_default()
    }
}

#[derive(Clone, Default)]
struct PressureEvidence {
    checks: BTreeMap<String, bool>,
    cleanup_checks: BTreeMap<String, bool>,
    memory_offered: u64,
    memory_admitted: u64,
    memory_refused: u64,
    memory_completed: u64,
    disk_offered: u64,
    disk_admitted: u64,
    disk_refused: u64,
    disk_completed: u64,
    disk_cancelled_after_admission: u64,
    disk_promotion_failures: u64,
    control_offered: u64,
    control_admitted: u64,
    control_refused: u64,
    control_completed: u64,
    maximum_concurrency: u64,
    peak_memory_charged_bytes: usize,
    peak_memory_charged_entries: usize,
    peak_disk_charged_bytes: usize,
    peak_disk_charged_entries: usize,
    peak_pending_headroom_bytes: usize,
    peak_pending_headroom_reservations: usize,
    free_space_probe_calls: usize,
    minimum_observed_free_bytes: usize,
    headroom_refusal_events: u64,
    freed_memory_bytes: usize,
    freed_disk_bytes: usize,
}

impl PressureEvidence {
    fn check(&mut self, name: &str, passed: bool) {
        self.checks
            .entry(name.to_owned())
            .and_modify(|previous| *previous &= passed)
            .or_insert(passed);
    }

    fn observe_memory(&mut self, budget: &TierBudget) {
        self.peak_memory_charged_bytes = self
            .peak_memory_charged_bytes
            .max(budget.byte_limit().saturating_sub(budget.available_bytes()));
        self.peak_memory_charged_entries = self.peak_memory_charged_entries.max(
            budget
                .entry_limit()
                .saturating_sub(budget.available_entries()),
        );
    }

    fn observe_disk(&mut self, budget: &TierBudget) {
        self.peak_disk_charged_bytes = self
            .peak_disk_charged_bytes
            .max(budget.byte_limit().saturating_sub(budget.available_bytes()));
        self.peak_disk_charged_entries = self.peak_disk_charged_entries.max(
            budget
                .entry_limit()
                .saturating_sub(budget.available_entries()),
        );
        self.peak_pending_headroom_bytes = self
            .peak_pending_headroom_bytes
            .max(budget.pending_headroom_bytes().unwrap_or_default());
        self.peak_pending_headroom_reservations = self
            .peak_pending_headroom_reservations
            .max(budget.pending_headroom_reservations().unwrap_or_default());
    }

    fn total_offered(&self) -> u64 {
        self.memory_offered + self.disk_offered + self.control_offered
    }

    fn total_completed(&self) -> u64 {
        self.memory_completed + self.disk_completed + self.control_completed
    }

    fn report_fields(&self) -> BTreeMap<String, String> {
        BTreeMap::from([
            (
                "accounting_scope".to_owned(),
                "TierBudget application accounting; excludes allocator overhead; process RSS not measured"
                    .to_owned(),
            ),
            (
                "admissions".to_owned(),
                format!(
                    "memory(offered={},admitted={},refused={});disk(offered={},admitted={},refused={});control(offered={},admitted={},refused={})",
                    self.memory_offered,
                    self.memory_admitted,
                    self.memory_refused,
                    self.disk_offered,
                    self.disk_admitted,
                    self.disk_refused,
                    self.control_offered,
                    self.control_admitted,
                    self.control_refused
                ),
            ),
            (
                "outcomes".to_owned(),
                format!(
                    "cancelled_after_admission={},failed_promotions={}",
                    self.disk_cancelled_after_admission, self.disk_promotion_failures
                ),
            ),
            (
                "budget_peaks".to_owned(),
                format!(
                    "memory_bytes={},memory_entries={},disk_bytes={},disk_entries={},pending_bytes={},pending_reservations={}",
                    self.peak_memory_charged_bytes,
                    self.peak_memory_charged_entries,
                    self.peak_disk_charged_bytes,
                    self.peak_disk_charged_entries,
                    self.peak_pending_headroom_bytes,
                    self.peak_pending_headroom_reservations
                ),
            ),
            (
                "headroom".to_owned(),
                format!(
                    "floor={},probe_calls={},minimum_observed={},refusal_events={}",
                    MINIMUM_FREE_BYTES,
                    self.free_space_probe_calls,
                    self.minimum_observed_free_bytes,
                    self.headroom_refusal_events
                ),
            ),
            (
                "freed_occupancy".to_owned(),
                format!(
                    "memory_bytes={},disk_bytes={}",
                    self.freed_memory_bytes, self.freed_disk_bytes
                ),
            ),
        ])
    }
}

async fn exercise_pressure(context: &ScenarioContext) -> Result<PressureEvidence, String> {
    let mut evidence = PressureEvidence {
        minimum_observed_free_bytes: usize::MAX,
        ..PressureEvidence::default()
    };
    exercise_memory_budgets(&mut evidence).await;
    exercise_disk_byte_entry_and_pin_limits(&mut evidence, &context.scratch_dir).await?;
    exercise_cancel_failure_and_reopen(&mut evidence, &context.scratch_dir).await?;
    exercise_shared_headroom_and_concurrent_admission(&mut evidence, &context.scratch_dir).await?;
    exercise_unconstrained_control(&mut evidence, &context.scratch_dir).await?;
    if evidence.minimum_observed_free_bytes == usize::MAX {
        evidence.minimum_observed_free_bytes = 0;
    }
    evidence.cleanup_checks.insert(
        "scenario_scratch_has_no_staging_files".to_owned(),
        count_all_stage_files(&context.scratch_dir) == 0,
    );
    Ok(evidence)
}

async fn exercise_memory_budgets(evidence: &mut PressureEvidence) {
    let byte_budget = Arc::new(TierBudget::new(8, 8));
    let byte_left = MemoryStore::with_admission(1, 4, 64, Arc::clone(&byte_budget)).unwrap();
    let byte_right = MemoryStore::with_admission(1, 4, 64, Arc::clone(&byte_budget)).unwrap();
    evidence.memory_offered += 1;
    let first = byte_left.put(b"a", b"1234567", TTL).await;
    evidence.memory_admitted += u64::from(first.is_ok());
    evidence.memory_completed += u64::from(first.is_ok());
    evidence.observe_memory(&byte_budget);
    evidence.check("memory_byte_budget_admits_exact_limit", first.is_ok());
    evidence.memory_offered += 1;
    let over_bytes = byte_right.put(b"b", b"x", TTL).await;
    let byte_refused = matches!(over_bytes, Err(AdmittedMemoryError::Full));
    evidence.memory_refused += u64::from(byte_refused);
    evidence.memory_completed += 1;
    evidence.observe_memory(&byte_budget);
    evidence.check("memory_byte_limit_refuses_across_stores", byte_refused);
    let memory_before = charged_bytes(&byte_budget);
    byte_left.remove(b"a");
    let memory_after = charged_bytes(&byte_budget);
    evidence.freed_memory_bytes += memory_before.saturating_sub(memory_after);
    evidence.observe_memory(&byte_budget);
    evidence.memory_offered += 1;
    let byte_reused = byte_right.put(b"b", b"x", TTL).await;
    evidence.memory_admitted += u64::from(byte_reused.is_ok());
    evidence.memory_completed += u64::from(byte_reused.is_ok());
    evidence.observe_memory(&byte_budget);
    evidence.check(
        "memory_byte_capacity_reused_after_remove",
        byte_reused.is_ok(),
    );
    byte_right.remove(b"b");

    let entry_budget = Arc::new(TierBudget::new(128, 1));
    let entry_left = MemoryStore::with_admission(1, 4, 64, Arc::clone(&entry_budget)).unwrap();
    let entry_right = MemoryStore::with_admission(1, 4, 64, Arc::clone(&entry_budget)).unwrap();
    evidence.memory_offered += 1;
    let first = entry_left.put(b"a", b"x", TTL).await;
    evidence.memory_admitted += u64::from(first.is_ok());
    evidence.memory_completed += u64::from(first.is_ok());
    evidence.observe_memory(&entry_budget);
    evidence.check("memory_entry_budget_admits_first_store", first.is_ok());
    evidence.memory_offered += 1;
    let over_entries = entry_right.put(b"b", b"y", TTL).await;
    let entry_refused = matches!(over_entries, Err(AdmittedMemoryError::Full));
    evidence.memory_refused += u64::from(entry_refused);
    evidence.memory_completed += 1;
    evidence.observe_memory(&entry_budget);
    evidence.check("memory_entry_limit_refuses_across_stores", entry_refused);
    let memory_before = charged_bytes(&entry_budget);
    entry_left.remove(b"a");
    let memory_after = charged_bytes(&entry_budget);
    evidence.freed_memory_bytes += memory_before.saturating_sub(memory_after);
    evidence.observe_memory(&entry_budget);
    evidence.memory_offered += 1;
    let entry_reused = entry_right.put(b"b", b"y", TTL).await;
    evidence.memory_admitted += u64::from(entry_reused.is_ok());
    evidence.memory_completed += u64::from(entry_reused.is_ok());
    evidence.observe_memory(&entry_budget);
    evidence.check(
        "memory_entry_capacity_reused_after_remove",
        entry_reused.is_ok(),
    );
    entry_right.remove(b"b");

    let combined_budget = Arc::new(TierBudget::new(8, 1));
    let combined_left =
        MemoryStore::with_admission(1, 4, 64, Arc::clone(&combined_budget)).unwrap();
    let combined_right =
        MemoryStore::with_admission(1, 4, 64, Arc::clone(&combined_budget)).unwrap();
    evidence.memory_offered += 1;
    let first = combined_left.put(b"key", b"12345", TTL).await;
    evidence.memory_admitted += u64::from(first.is_ok());
    evidence.memory_completed += u64::from(first.is_ok());
    evidence.observe_memory(&combined_budget);
    evidence.check(
        "memory_combined_byte_and_entry_limit_admits_exact_limit",
        first.is_ok(),
    );
    evidence.memory_offered += 1;
    let over_combined = combined_right.put(b"b", b"x", TTL).await;
    let combined_refused = matches!(over_combined, Err(AdmittedMemoryError::Full));
    evidence.memory_refused += u64::from(combined_refused);
    evidence.memory_completed += 1;
    evidence.observe_memory(&combined_budget);
    evidence.check(
        "memory_combined_limit_refuses_across_stores",
        combined_refused,
    );
    let memory_before = charged_bytes(&combined_budget);
    combined_left.remove(b"key");
    let memory_after = charged_bytes(&combined_budget);
    evidence.freed_memory_bytes += memory_before.saturating_sub(memory_after);
    evidence.observe_memory(&combined_budget);
    evidence.memory_offered += 1;
    let combined_reused = combined_right.put(b"b", b"x", TTL).await;
    evidence.memory_admitted += u64::from(combined_reused.is_ok());
    evidence.memory_completed += u64::from(combined_reused.is_ok());
    evidence.observe_memory(&combined_budget);
    evidence.check("memory_combined_capacity_reused", combined_reused.is_ok());
    combined_right.remove(b"b");
    evidence.check(
        "memory_budgets_return_to_zero_charged_bytes_and_entries",
        [byte_budget, entry_budget, combined_budget]
            .iter()
            .all(|budget| {
                budget.available_bytes() == budget.byte_limit()
                    && budget.available_entries() == budget.entry_limit()
            }),
    );
}

async fn exercise_disk_byte_entry_and_pin_limits(
    evidence: &mut PressureEvidence,
    scratch: &Path,
) -> Result<(), String> {
    let byte_key = b"byte-a";
    let byte_other_key = b"byte-b";
    let value = b"0123456789";
    let byte_charge = record_bytes(byte_key, value);
    let byte_budget = Arc::new(TierBudget::new(byte_charge, 4));
    let byte_memory = Arc::new(TierBudget::new(4096, 64));
    let byte_root = scratch.join("disk-byte-only");
    let byte_store = DiskStore::open(disk_config(
        &byte_root,
        Arc::clone(&byte_budget),
        Arc::clone(&byte_memory),
        normal_integrity(),
    ))
    .await
    .map_err(|error| error.to_string())?;
    evidence.disk_offered += 1;
    let first = byte_store.put(byte_key, value, TTL).await;
    evidence.disk_admitted += u64::from(first.is_ok());
    evidence.disk_completed += 1;
    evidence.observe_disk(&byte_budget);
    evidence.observe_memory(&byte_memory);
    evidence.check("disk_byte_budget_admits_exact_record", first.is_ok());
    let byte_pin = byte_store
        .get_pinned(byte_key)
        .await
        .map_err(|error| error.to_string())?;
    evidence.observe_memory(&byte_memory);
    evidence.disk_offered += 1;
    let over_bytes = byte_store.put(byte_other_key, value, TTL).await;
    let byte_refused = matches!(&over_bytes, Err(DiskError::Capacity));
    evidence.disk_refused += u64::from(byte_refused);
    evidence.disk_completed += 1;
    evidence.observe_disk(&byte_budget);
    evidence.observe_memory(&byte_memory);
    evidence.check(
        "disk_byte_limit_refuses_while_existing_file_is_pinned",
        byte_refused,
    );
    drop(byte_pin);
    evidence.disk_offered += 1;
    let byte_reused = byte_store.put(byte_other_key, value, TTL).await;
    evidence.disk_admitted += u64::from(byte_reused.is_ok());
    evidence.disk_refused += u64::from(matches!(&byte_reused, Err(DiskError::Capacity)));
    evidence.disk_completed += 1;
    evidence.observe_disk(&byte_budget);
    evidence.observe_memory(&byte_memory);
    let byte_evicted = byte_store
        .get(byte_key)
        .await
        .map_err(|error| error.to_string())?
        .is_none();
    evidence.check(
        "disk_byte_limit_reclaims_released_entry",
        byte_reused.is_ok() && byte_evicted,
    );
    let before = charged_bytes(&byte_budget);
    byte_store
        .invalidate(byte_other_key)
        .await
        .map_err(|error| error.to_string())?;
    let after = charged_bytes(&byte_budget);
    evidence.freed_disk_bytes += before.saturating_sub(after);
    evidence.observe_disk(&byte_budget);
    byte_store
        .close()
        .await
        .map_err(|error| error.to_string())?;
    evidence.observe_memory(&byte_memory);
    evidence.check(
        "disk_byte_store_returns_read_budget_after_close",
        byte_memory.available_bytes() == byte_memory.byte_limit()
            && byte_memory.available_entries() == byte_memory.entry_limit(),
    );

    let entry_key = b"entry-a";
    let entry_other_key = b"entry-b";
    let entry_charge = record_bytes(entry_key, value);
    let entry_budget = Arc::new(TierBudget::new(8 * entry_charge, 1));
    let entry_memory = Arc::new(TierBudget::new(4096, 64));
    let entry_store = DiskStore::open(disk_config(
        scratch.join("disk-entry-only"),
        Arc::clone(&entry_budget),
        Arc::clone(&entry_memory),
        normal_integrity(),
    ))
    .await
    .map_err(|error| error.to_string())?;
    evidence.disk_offered += 1;
    let first = entry_store.put(entry_key, value, TTL).await;
    evidence.disk_admitted += u64::from(first.is_ok());
    evidence.disk_completed += 1;
    evidence.observe_disk(&entry_budget);
    evidence.observe_memory(&entry_memory);
    evidence.check("disk_entry_budget_admits_first_record", first.is_ok());
    let entry_pin = entry_store
        .get_pinned(entry_key)
        .await
        .map_err(|error| error.to_string())?;
    evidence.observe_memory(&entry_memory);
    evidence.disk_offered += 1;
    let over_entries = entry_store.put(entry_other_key, value, TTL).await;
    let entry_refused = matches!(&over_entries, Err(DiskError::Capacity));
    evidence.disk_refused += u64::from(entry_refused);
    evidence.disk_completed += 1;
    evidence.observe_disk(&entry_budget);
    evidence.observe_memory(&entry_memory);
    evidence.check(
        "disk_entry_limit_refuses_while_existing_file_is_pinned",
        entry_refused,
    );
    drop(entry_pin);
    evidence.disk_offered += 1;
    let entry_reused = entry_store.put(entry_other_key, value, TTL).await;
    evidence.disk_admitted += u64::from(entry_reused.is_ok());
    evidence.disk_refused += u64::from(matches!(&entry_reused, Err(DiskError::Capacity)));
    evidence.disk_completed += 1;
    evidence.observe_disk(&entry_budget);
    evidence.observe_memory(&entry_memory);
    let entry_evicted = entry_store
        .get(entry_key)
        .await
        .map_err(|error| error.to_string())?
        .is_none();
    evidence.check(
        "disk_entry_limit_reclaims_released_entry",
        entry_reused.is_ok() && entry_evicted,
    );
    let before = charged_bytes(&entry_budget);
    entry_store
        .invalidate(entry_other_key)
        .await
        .map_err(|error| error.to_string())?;
    let after = charged_bytes(&entry_budget);
    evidence.freed_disk_bytes += before.saturating_sub(after);
    evidence.observe_disk(&entry_budget);
    entry_store
        .close()
        .await
        .map_err(|error| error.to_string())?;
    evidence.observe_memory(&entry_memory);
    evidence.check(
        "disk_entry_store_returns_read_budget_after_close",
        entry_memory.available_bytes() == entry_memory.byte_limit()
            && entry_memory.available_entries() == entry_memory.entry_limit(),
    );

    let combined_key_a = b"both-a";
    let combined_key_b = b"both-b";
    let combined_key_c = b"both-c";
    let combined_charge = record_bytes(combined_key_a, value);
    let combined_budget = Arc::new(TierBudget::new(2 * combined_charge, 2));
    let combined_memory = Arc::new(TierBudget::new(4096, 64));
    let combined_store = DiskStore::open(disk_config(
        scratch.join("disk-byte-and-entry"),
        Arc::clone(&combined_budget),
        Arc::clone(&combined_memory),
        normal_integrity(),
    ))
    .await
    .map_err(|error| error.to_string())?;
    for key in [combined_key_a.as_slice(), combined_key_b.as_slice()] {
        evidence.disk_offered += 1;
        let result = combined_store.put(key, value, TTL).await;
        evidence.disk_admitted += u64::from(result.is_ok());
        evidence.disk_refused += u64::from(matches!(&result, Err(DiskError::Capacity)));
        evidence.disk_completed += 1;
        evidence.observe_disk(&combined_budget);
        evidence.observe_memory(&combined_memory);
        evidence.check(
            "disk_combined_budget_admits_within_both_limits",
            result.is_ok(),
        );
    }
    let pin_a = combined_store
        .get_pinned(combined_key_a)
        .await
        .map_err(|error| error.to_string())?;
    let pin_b = combined_store
        .get_pinned(combined_key_b)
        .await
        .map_err(|error| error.to_string())?;
    evidence.observe_memory(&combined_memory);
    evidence.disk_offered += 1;
    let over_combined = combined_store.put(combined_key_c, value, TTL).await;
    let combined_refused = matches!(&over_combined, Err(DiskError::Capacity));
    evidence.disk_refused += u64::from(combined_refused);
    evidence.disk_completed += 1;
    evidence.observe_disk(&combined_budget);
    evidence.observe_memory(&combined_memory);
    let both_pinned_survive = combined_store
        .get(combined_key_a)
        .await
        .map_err(|error| error.to_string())?
        .is_some()
        && combined_store
            .get(combined_key_b)
            .await
            .map_err(|error| error.to_string())?
            .is_some();
    evidence.check(
        "disk_combined_limits_refuse_when_all_candidates_are_pinned",
        combined_refused && both_pinned_survive,
    );
    drop(pin_a);
    evidence.disk_offered += 1;
    let after_release = combined_store.put(combined_key_c, value, TTL).await;
    evidence.disk_admitted += u64::from(after_release.is_ok());
    evidence.disk_refused += u64::from(matches!(&after_release, Err(DiskError::Capacity)));
    evidence.disk_completed += 1;
    evidence.observe_disk(&combined_budget);
    evidence.observe_memory(&combined_memory);
    let released_entry_reclaimed = combined_store
        .get(combined_key_a)
        .await
        .map_err(|error| error.to_string())?
        .is_none();
    let pinned_entry_survived = combined_store
        .get(combined_key_b)
        .await
        .map_err(|error| error.to_string())?
        .is_some();
    let new_entry_present = combined_store
        .get(combined_key_c)
        .await
        .map_err(|error| error.to_string())?
        .is_some();
    evidence.check(
        "disk_released_entry_is_reclaimed_and_pinned_entry_survives",
        after_release.is_ok()
            && released_entry_reclaimed
            && pinned_entry_survived
            && new_entry_present,
    );
    drop(pin_b);
    let before = charged_bytes(&combined_budget);
    combined_store
        .invalidate(combined_key_b)
        .await
        .map_err(|error| error.to_string())?;
    combined_store
        .invalidate(combined_key_c)
        .await
        .map_err(|error| error.to_string())?;
    let after = charged_bytes(&combined_budget);
    evidence.freed_disk_bytes += before.saturating_sub(after);
    evidence.observe_disk(&combined_budget);
    evidence.check(
        "disk_byte_and_entry_capacity_reusable_after_release",
        combined_budget.available_bytes() == combined_budget.byte_limit()
            && combined_budget.available_entries() == combined_budget.entry_limit(),
    );
    combined_store
        .close()
        .await
        .map_err(|error| error.to_string())?;
    evidence.observe_memory(&combined_memory);
    evidence.check(
        "disk_combined_store_returns_read_budget_after_close",
        combined_memory.available_bytes() == combined_memory.byte_limit()
            && combined_memory.available_entries() == combined_memory.entry_limit(),
    );
    Ok(())
}

async fn exercise_cancel_failure_and_reopen(
    evidence: &mut PressureEvidence,
    scratch: &Path,
) -> Result<(), String> {
    let cancel_key = b"cancel";
    let cancel_value = b"staged before cancellation";
    let cancel_charge = record_bytes(cancel_key, cancel_value);
    let disk_limit = 4 * cancel_charge;
    let free = Arc::new(AtomicUsize::new(MINIMUM_FREE_BYTES + disk_limit));
    let free_probe_calls = Arc::new(AtomicUsize::new(0));
    let minimum_free_seen = Arc::new(AtomicUsize::new(usize::MAX));
    let probe_free = Arc::clone(&free);
    let probe_calls = Arc::clone(&free_probe_calls);
    let probe_minimum = Arc::clone(&minimum_free_seen);
    let disk_budget = Arc::new(TierBudget::with_headroom_probe(
        disk_limit,
        4,
        MINIMUM_FREE_BYTES,
        move || {
            probe_calls.fetch_add(1, Ordering::AcqRel);
            let current = probe_free.load(Ordering::Acquire);
            probe_minimum.fetch_min(current, Ordering::AcqRel);
            Some(current)
        },
    ));
    let memory_budget = Arc::new(TierBudget::new(4096, 64));
    let gate = Arc::new(WriteGate::default());
    let cancel_root = scratch.join("cancel-and-reopen");
    let cancel_store = Arc::new(
        DiskStore::open(disk_config(
            &cancel_root,
            Arc::clone(&disk_budget),
            Arc::clone(&memory_budget),
            Arc::new(FixtureIntegrity::gated(Arc::clone(&gate))),
        ))
        .await
        .map_err(|error| error.to_string())?,
    );
    let writer_store = Arc::clone(&cancel_store);
    evidence.disk_offered += 1;
    let writer = tokio::spawn(async move { writer_store.put(cancel_key, cancel_value, TTL).await });
    let reached_stage = wait_until(|| gate.entered.load(Ordering::Acquire) > 0).await;
    evidence.observe_disk(&disk_budget);
    evidence.observe_memory(&memory_budget);
    let staged_path = first_stage_path(&object_dir(&cancel_root));
    let stage_was_live = reached_stage
        && staged_path.is_some()
        && disk_budget.pending_headroom_bytes() == Some(cancel_charge)
        && disk_budget.pending_headroom_reservations() == Some(1);
    evidence.check("cancelled_write_reaches_staged_reservation", stage_was_live);
    if stage_was_live {
        evidence.disk_admitted += 1;
        evidence.peak_pending_headroom_bytes = evidence
            .peak_pending_headroom_bytes
            .max(disk_budget.pending_headroom_bytes().unwrap_or_default());
        evidence.peak_pending_headroom_reservations =
            evidence.peak_pending_headroom_reservations.max(
                disk_budget
                    .pending_headroom_reservations()
                    .unwrap_or_default(),
            );
        evidence.maximum_concurrency = evidence.maximum_concurrency.max(1);
        writer.abort();
    }
    gate.release.store(true, Ordering::Release);
    let writer_result = writer.await;
    let cancelled = matches!(&writer_result, Err(error) if error.is_cancelled());
    if cancelled && stage_was_live {
        evidence.disk_cancelled_after_admission += 1;
    } else if !stage_was_live {
        evidence.disk_completed += 1;
        match writer_result {
            Ok(Ok(())) => evidence.disk_admitted += 1,
            Ok(Err(DiskError::Capacity)) => evidence.disk_refused += 1,
            _ => {}
        }
    }
    let cancel_stats = cancel_store
        .stats()
        .await
        .map_err(|error| error.to_string())?;
    let cancel_clean = cancelled
        && cancel_stats.entries == 0
        && disk_budget.pending_headroom_bytes() == Some(0)
        && disk_budget.pending_headroom_reservations() == Some(0)
        && disk_budget.available_bytes() == disk_budget.byte_limit()
        && disk_budget.available_entries() == disk_budget.entry_limit()
        && memory_budget.available_bytes() == memory_budget.byte_limit()
        && count_stage_files(&object_dir(&cancel_root)) == 0;
    evidence.observe_disk(&disk_budget);
    evidence.observe_memory(&memory_budget);
    evidence.check(
        "cancelled_write_releases_all_reservations_and_stage",
        cancel_clean,
    );

    let failed_root = scratch.join("failed-promotion");
    let removed_stage = Arc::new(AtomicBool::new(false));
    let failed_store = DiskStore::open(disk_config(
        &failed_root,
        Arc::clone(&disk_budget),
        Arc::clone(&memory_budget),
        Arc::new(FixtureIntegrity::removing_stage(
            object_dir(&failed_root),
            Arc::clone(&removed_stage),
        )),
    ))
    .await
    .map_err(|error| error.to_string())?;
    evidence.disk_offered += 1;
    let failed_promotion = failed_store.put(b"promotion", b"rename fault", TTL).await;
    evidence.disk_completed += 1;
    if matches!(&failed_promotion, Err(DiskError::Io(_))) && removed_stage.load(Ordering::Acquire) {
        evidence.disk_admitted += 1;
        evidence.disk_promotion_failures += 1;
    } else if matches!(&failed_promotion, Err(DiskError::Capacity)) {
        evidence.disk_refused += 1;
    }
    let failed_stats = failed_store
        .stats()
        .await
        .map_err(|error| error.to_string())?;
    let promotion_clean = matches!(&failed_promotion, Err(DiskError::Io(_)))
        && removed_stage.load(Ordering::Acquire)
        && failed_stats.entries == 0
        && disk_budget.pending_headroom_bytes() == Some(0)
        && disk_budget.pending_headroom_reservations() == Some(0)
        && count_stage_files(&object_dir(&failed_root)) == 0
        && disk_budget.available_bytes() == disk_budget.byte_limit()
        && disk_budget.available_entries() == disk_budget.entry_limit();
    evidence.observe_disk(&disk_budget);
    evidence.observe_memory(&memory_budget);
    evidence.check(
        "failed_atomic_promotion_releases_reservation_and_partial_file",
        promotion_clean,
    );

    evidence.disk_offered += 1;
    let reusable = cancel_store
        .put(b"reusable", b"after both faults", TTL)
        .await;
    evidence.disk_admitted += u64::from(reusable.is_ok());
    evidence.disk_refused += u64::from(matches!(&reusable, Err(DiskError::Capacity)));
    evidence.disk_completed += 1;
    evidence.observe_disk(&disk_budget);
    evidence.observe_memory(&memory_budget);
    let reusable_len = record_bytes(b"reusable", b"after both faults");
    if reusable.is_ok() {
        free.fetch_sub(reusable_len, Ordering::AcqRel);
    }
    evidence.check(
        "disk_capacity_reused_after_cancellation_and_promotion_failure",
        reusable.is_ok()
            && disk_budget.byte_limit() - disk_budget.available_bytes() == reusable_len
            && disk_budget.available_entries() + 1 == disk_budget.entry_limit(),
    );
    failed_store
        .close()
        .await
        .map_err(|error| error.to_string())?;
    let cancel_store = Arc::try_unwrap(cancel_store)
        .map_err(|_| "cancel store still has active references".to_owned())?;
    cancel_store
        .close()
        .await
        .map_err(|error| error.to_string())?;

    let objects = object_dir(&cancel_root);
    fs::write(
        objects.join("stage-1-1-1.tmp"),
        b"abandoned synthetic stage",
    )
    .map_err(|error| error.to_string())?;
    let reopened = DiskStore::open(disk_config(
        &cancel_root,
        Arc::clone(&disk_budget),
        Arc::clone(&memory_budget),
        normal_integrity(),
    ))
    .await
    .map_err(|error| error.to_string())?;
    let restored = reopened.stats().await.map_err(|error| error.to_string())?;
    evidence.observe_disk(&disk_budget);
    evidence.observe_memory(&memory_budget);
    let reopened_once = restored.entries == 1
        && restored.stored_bytes == reusable_len
        && disk_budget.byte_limit() - disk_budget.available_bytes() == reusable_len
        && disk_budget.entry_limit() - disk_budget.available_entries() == 1
        && disk_budget.pending_headroom_bytes() == Some(0)
        && disk_budget.pending_headroom_reservations() == Some(0)
        && count_stage_files(&objects) == 0;
    evidence.check(
        "reopen_reconciles_once_and_removes_abandoned_stage",
        reopened_once,
    );
    let restored_hit = reopened
        .get(b"reusable")
        .await
        .map_err(|error| error.to_string())?;
    evidence.check(
        "reopened_record_remains_readable",
        restored_hit
            .as_ref()
            .is_some_and(|hit| hit.value.as_ref() == b"after both faults"),
    );
    drop(restored_hit);
    evidence.disk_offered += 1;
    let additional = reopened.put(b"second", b"post-reconcile", TTL).await;
    evidence.disk_admitted += u64::from(additional.is_ok());
    evidence.disk_refused += u64::from(matches!(&additional, Err(DiskError::Capacity)));
    evidence.disk_completed += 1;
    evidence.observe_disk(&disk_budget);
    evidence.observe_memory(&memory_budget);
    let additional_len = record_bytes(b"second", b"post-reconcile");
    if additional.is_ok() {
        free.fetch_sub(additional_len, Ordering::AcqRel);
    }
    evidence.check(
        "capacity_remains_reusable_after_reconciliation",
        additional.is_ok(),
    );
    let before = charged_bytes(&disk_budget);
    reopened
        .invalidate(b"reusable")
        .await
        .map_err(|error| error.to_string())?;
    reopened
        .invalidate(b"second")
        .await
        .map_err(|error| error.to_string())?;
    let after = charged_bytes(&disk_budget);
    evidence.freed_disk_bytes += before.saturating_sub(after);
    let released_bytes = usize::from(reusable.is_ok()) * reusable_len
        + usize::from(additional.is_ok()) * additional_len;
    free.fetch_add(released_bytes, Ordering::AcqRel);
    evidence.observe_disk(&disk_budget);
    reopened.close().await.map_err(|error| error.to_string())?;
    evidence.free_space_probe_calls += free_probe_calls.load(Ordering::Acquire);
    evidence.minimum_observed_free_bytes = evidence
        .minimum_observed_free_bytes
        .min(minimum_free_seen.load(Ordering::Acquire));
    evidence.check(
        "reopened_disk_budget_fully_released",
        disk_budget.available_bytes() == disk_budget.byte_limit()
            && disk_budget.available_entries() == disk_budget.entry_limit()
            && disk_budget.pending_headroom_bytes() == Some(0)
            && disk_budget.pending_headroom_reservations() == Some(0)
            && memory_budget.available_bytes() == memory_budget.byte_limit(),
    );
    Ok(())
}

async fn exercise_shared_headroom_and_concurrent_admission(
    evidence: &mut PressureEvidence,
    scratch: &Path,
) -> Result<(), String> {
    let key = b"shared";
    let value = b"shared payload";
    let charge = record_bytes(key, value);
    let free = Arc::new(AtomicUsize::new(MINIMUM_FREE_BYTES + charge));
    let probe_calls = Arc::new(AtomicUsize::new(0));
    let minimum_seen = Arc::new(AtomicUsize::new(usize::MAX));
    let probe_free = Arc::clone(&free);
    let probe_count = Arc::clone(&probe_calls);
    let probe_minimum = Arc::clone(&minimum_seen);
    let disk_budget = Arc::new(TierBudget::with_headroom_probe(
        charge,
        1,
        MINIMUM_FREE_BYTES,
        move || {
            probe_count.fetch_add(1, Ordering::AcqRel);
            let current = probe_free.load(Ordering::Acquire);
            probe_minimum.fetch_min(current, Ordering::AcqRel);
            Some(current)
        },
    ));
    let memory_budget = Arc::new(TierBudget::new(4096, 64));
    let gate = Arc::new(WriteGate::default());
    let first_root = scratch.join("shared-store-a");
    let second_root = scratch.join("shared-store-b");
    let first = Arc::new(
        DiskStore::open(disk_config(
            &first_root,
            Arc::clone(&disk_budget),
            Arc::clone(&memory_budget),
            Arc::new(FixtureIntegrity::gated(Arc::clone(&gate))),
        ))
        .await
        .map_err(|error| error.to_string())?,
    );
    let second = Arc::new(
        DiskStore::open(disk_config(
            &second_root,
            Arc::clone(&disk_budget),
            Arc::clone(&memory_budget),
            Arc::new(FixtureIntegrity::gated(Arc::clone(&gate))),
        ))
        .await
        .map_err(|error| error.to_string())?,
    );
    evidence.disk_offered += 2;
    evidence.maximum_concurrency = evidence.maximum_concurrency.max(2);
    let first_task_store = Arc::clone(&first);
    let second_task_store = Arc::clone(&second);
    let first_task = tokio::spawn(async move { first_task_store.put(key, value, TTL).await });
    let second_task = tokio::spawn(async move { second_task_store.put(key, value, TTL).await });
    let gate_entered = wait_until(|| gate.entered.load(Ordering::Acquire) > 0).await;
    evidence.observe_disk(&disk_budget);
    let pending_bytes = disk_budget.pending_headroom_bytes().unwrap_or_default();
    let pending_reservations = disk_budget
        .pending_headroom_reservations()
        .unwrap_or_default();
    evidence.peak_pending_headroom_bytes = evidence.peak_pending_headroom_bytes.max(pending_bytes);
    evidence.peak_pending_headroom_reservations = evidence
        .peak_pending_headroom_reservations
        .max(pending_reservations);
    let one_is_waiting_and_one_refused =
        wait_until(|| first_task.is_finished() || second_task.is_finished()).await;
    let exact_pending = gate_entered
        && one_is_waiting_and_one_refused
        && gate.entered.load(Ordering::Acquire) == 1
        && pending_bytes == charge
        && pending_reservations == 1
        && disk_budget.byte_limit() - disk_budget.available_bytes() == charge
        && disk_budget.entry_limit() - disk_budget.available_entries() == 1;
    evidence.check(
        "shared_budget_serializes_concurrent_disk_admission",
        exact_pending,
    );
    gate.release.store(true, Ordering::Release);
    let first_result = first_task.await.map_err(|error| error.to_string())?;
    let second_result = second_task.await.map_err(|error| error.to_string())?;
    let first_ok = first_result.is_ok();
    let second_ok = second_result.is_ok();
    let first_refused = matches!(&first_result, Err(DiskError::Capacity));
    let second_refused = matches!(&second_result, Err(DiskError::Capacity));
    let one_admitted_one_refused = first_ok ^ second_ok
        && matches!(
            if first_ok {
                &second_result
            } else {
                &first_result
            },
            Err(DiskError::Capacity)
        );
    evidence.disk_admitted += u64::from(first_ok) + u64::from(second_ok);
    evidence.disk_refused += u64::from(first_refused) + u64::from(second_refused);
    evidence.disk_completed += 2;
    evidence.observe_disk(&disk_budget);
    evidence.check(
        "shared_budget_offers_two_and_admits_exactly_one",
        one_admitted_one_refused,
    );
    let (owner, other) = if first_ok {
        (&first, &second)
    } else {
        (&second, &first)
    };
    free.store(MINIMUM_FREE_BYTES, Ordering::Release);
    let owner_pin = owner
        .get_pinned(key)
        .await
        .map_err(|error| error.to_string())?
        .ok_or_else(|| "admitted shared key disappeared before pinning".to_owned())?;
    let calls_before_shared_refusal = probe_calls.load(Ordering::Acquire);
    evidence.disk_offered += 1;
    let pinned_refusal = other.put(b"pinned", value, TTL).await;
    let pinned_refused = matches!(&pinned_refusal, Err(DiskError::Capacity));
    evidence.disk_refused += u64::from(pinned_refused);
    evidence.disk_completed += 1;
    evidence.observe_disk(&disk_budget);
    let owner_still_has_key = owner
        .get(key)
        .await
        .map_err(|error| error.to_string())?
        .is_some();
    evidence.check(
        "pinned_shared_record_survives_other_store_admission",
        pinned_refused
            && probe_calls.load(Ordering::Acquire) == calls_before_shared_refusal
            && owner_still_has_key,
    );
    drop(owner_pin);
    let before = charged_bytes(&disk_budget);
    owner
        .invalidate(key)
        .await
        .map_err(|error| error.to_string())?;
    let after = charged_bytes(&disk_budget);
    evidence.freed_disk_bytes += before.saturating_sub(after);
    free.store(MINIMUM_FREE_BYTES, Ordering::Release);
    evidence.disk_offered += 1;
    let calls_before_low_headroom = probe_calls.load(Ordering::Acquire);
    let low_headroom = other.put(b"second", value, TTL).await;
    let refused_for_headroom = matches!(&low_headroom, Err(DiskError::Capacity))
        && probe_calls.load(Ordering::Acquire) > calls_before_low_headroom
        && disk_budget.available_bytes() == disk_budget.byte_limit()
        && disk_budget.available_entries() == disk_budget.entry_limit();
    evidence.disk_refused += u64::from(refused_for_headroom);
    evidence.disk_completed += 1;
    evidence.headroom_refusal_events += u64::from(refused_for_headroom);
    evidence.observe_disk(&disk_budget);
    evidence.check(
        "synthetic_free_space_floor_rejects_with_capacity_available",
        refused_for_headroom,
    );
    free.store(MINIMUM_FREE_BYTES + charge, Ordering::Release);
    evidence.disk_offered += 1;
    let headroom_reused = other.put(b"second", value, TTL).await;
    evidence.disk_admitted += u64::from(headroom_reused.is_ok());
    evidence.disk_refused += u64::from(matches!(&headroom_reused, Err(DiskError::Capacity)));
    evidence.disk_completed += 1;
    evidence.observe_disk(&disk_budget);
    evidence.check(
        "headroom_capacity_reused_after_free_space_returns",
        headroom_reused.is_ok(),
    );
    let before = charged_bytes(&disk_budget);
    other
        .invalidate(b"second")
        .await
        .map_err(|error| error.to_string())?;
    let after = charged_bytes(&disk_budget);
    evidence.freed_disk_bytes += before.saturating_sub(after);
    free.store(MINIMUM_FREE_BYTES + charge, Ordering::Release);
    evidence.free_space_probe_calls += probe_calls.load(Ordering::Acquire);
    evidence.minimum_observed_free_bytes = evidence
        .minimum_observed_free_bytes
        .min(minimum_seen.load(Ordering::Acquire));
    evidence.check(
        "headroom_probe_observes_synthetic_pressure",
        probe_calls.load(Ordering::Acquire) > 0
            && minimum_seen.load(Ordering::Acquire) == MINIMUM_FREE_BYTES,
    );
    let first = Arc::try_unwrap(first)
        .map_err(|_| "first disk store still has active references".to_owned())?;
    first.close().await.map_err(|error| error.to_string())?;
    let second = Arc::try_unwrap(second)
        .map_err(|_| "second disk store still has active references".to_owned())?;
    second.close().await.map_err(|error| error.to_string())?;
    evidence.check(
        "shared_budget_and_headroom_pending_return_to_zero",
        disk_budget.available_bytes() == disk_budget.byte_limit()
            && disk_budget.available_entries() == disk_budget.entry_limit()
            && disk_budget.pending_headroom_bytes() == Some(0)
            && disk_budget.pending_headroom_reservations() == Some(0),
    );
    Ok(())
}

async fn exercise_unconstrained_control(
    evidence: &mut PressureEvidence,
    scratch: &Path,
) -> Result<(), String> {
    let key = b"shared";
    let value = b"shared payload";
    let charge = record_bytes(key, value);
    let control_probe_calls = Arc::new(AtomicUsize::new(0));
    let probe_calls = Arc::clone(&control_probe_calls);
    let control_budget = Arc::new(TierBudget::with_headroom_probe(
        2 * charge,
        2,
        0,
        move || {
            probe_calls.fetch_add(1, Ordering::AcqRel);
            Some(usize::MAX)
        },
    ));
    let memory_budget = Arc::new(TierBudget::new(16 * 1024, 64));
    let gate = Arc::new(WriteGate::default());
    let first = Arc::new(
        DiskStore::open(disk_config(
            scratch.join("unconstrained-a"),
            Arc::clone(&control_budget),
            Arc::clone(&memory_budget),
            Arc::new(FixtureIntegrity::gated(Arc::clone(&gate))),
        ))
        .await
        .map_err(|error| error.to_string())?,
    );
    let second = Arc::new(
        DiskStore::open(disk_config(
            scratch.join("unconstrained-b"),
            Arc::clone(&control_budget),
            Arc::clone(&memory_budget),
            Arc::new(FixtureIntegrity::gated(Arc::clone(&gate))),
        ))
        .await
        .map_err(|error| error.to_string())?,
    );
    evidence.control_offered += 2;
    evidence.maximum_concurrency = evidence.maximum_concurrency.max(2);
    let first_task = tokio::spawn({
        let store = Arc::clone(&first);
        async move { store.put(key, value, TTL).await }
    });
    let second_task = tokio::spawn({
        let store = Arc::clone(&second);
        async move { store.put(key, value, TTL).await }
    });
    let both_admitted_pending = wait_until(|| gate.entered.load(Ordering::Acquire) == 2).await;
    evidence.observe_disk(&control_budget);
    evidence.peak_pending_headroom_bytes = evidence
        .peak_pending_headroom_bytes
        .max(control_budget.pending_headroom_bytes().unwrap_or_default());
    evidence.peak_pending_headroom_reservations = evidence.peak_pending_headroom_reservations.max(
        control_budget
            .pending_headroom_reservations()
            .unwrap_or_default(),
    );
    let control_overlap = both_admitted_pending
        && control_budget.pending_headroom_bytes() == Some(2 * charge)
        && control_budget.pending_headroom_reservations() == Some(2)
        && control_budget.byte_limit() - control_budget.available_bytes() == 2 * charge
        && control_budget.entry_limit() - control_budget.available_entries() == 2;
    gate.release.store(true, Ordering::Release);
    evidence.check(
        "unconstrained_control_reaches_two_simultaneous_reservations",
        control_overlap,
    );
    let mut successful = 0u64;
    let mut refused = 0u64;
    for result in [
        first_task.await.map_err(|error| error.to_string())?,
        second_task.await.map_err(|error| error.to_string())?,
    ] {
        if result.is_ok() {
            successful += 1;
        } else if matches!(&result, Err(DiskError::Capacity)) {
            refused += 1;
        }
    }
    evidence.control_admitted += successful;
    evidence.control_refused += refused;
    evidence.control_completed += 2;
    evidence.free_space_probe_calls += control_probe_calls.load(Ordering::Acquire);
    evidence.observe_disk(&control_budget);
    evidence.observe_memory(&memory_budget);
    evidence.check(
        "unconstrained_control_admits_same_concurrent_offer",
        successful == 2
            && refused == 0
            && control_budget.byte_limit() - control_budget.available_bytes() == 2 * charge
            && control_budget.entry_limit() - control_budget.available_entries() == 2,
    );
    let first = Arc::try_unwrap(first)
        .map_err(|_| "control store A still has active references".to_owned())?;
    let second = Arc::try_unwrap(second)
        .map_err(|_| "control store B still has active references".to_owned())?;
    first.close().await.map_err(|error| error.to_string())?;
    second.close().await.map_err(|error| error.to_string())?;
    evidence.observe_memory(&memory_budget);
    evidence.check(
        "control_budget_released_after_store_close",
        control_budget.available_bytes() == control_budget.byte_limit()
            && control_budget.available_entries() == control_budget.entry_limit()
            && memory_budget.available_bytes() == memory_budget.byte_limit()
            && memory_budget.available_entries() == memory_budget.entry_limit(),
    );
    evidence.check(
        "constrained_pressure_did_not_silently_pass",
        evidence.disk_refused > 0,
    );
    evidence.cleanup_checks.insert(
        "all_pending_reservations_released".to_owned(),
        evidence.peak_pending_headroom_reservations > 0
            && evidence
                .checks
                .get("shared_budget_and_headroom_pending_return_to_zero")
                .copied()
                .unwrap_or(false)
            && evidence
                .checks
                .get("reopened_disk_budget_fully_released")
                .copied()
                .unwrap_or(false),
    );
    Ok(())
}

#[derive(Default)]
struct WriteGate {
    entered: AtomicUsize,
    release: AtomicBool,
}

enum IntegrityAction {
    Normal,
    Gate(Arc<WriteGate>),
    RemoveStage {
        object_dir: PathBuf,
        removed: Arc<AtomicBool>,
    },
}

struct FixtureIntegrity {
    action: IntegrityAction,
}

impl FixtureIntegrity {
    fn gated(gate: Arc<WriteGate>) -> Self {
        Self {
            action: IntegrityAction::Gate(gate),
        }
    }

    fn removing_stage(object_dir: PathBuf, removed: Arc<AtomicBool>) -> Self {
        Self {
            action: IntegrityAction::RemoveStage {
                object_dir,
                removed,
            },
        }
    }
}

impl IntegrityProvider for FixtureIntegrity {
    fn digest(
        &self,
        key: &[u8],
        value: &[u8],
        expires_unix_ms: u64,
        created_unix_ms: u64,
    ) -> [u8; 32] {
        match &self.action {
            IntegrityAction::Normal => {}
            IntegrityAction::Gate(gate) => {
                gate.entered.fetch_add(1, Ordering::AcqRel);
                while !gate.release.load(Ordering::Acquire) {
                    thread::yield_now();
                }
            }
            IntegrityAction::RemoveStage {
                object_dir,
                removed,
            } => {
                if let Some(stage) = first_stage_path(object_dir)
                    && fs::remove_file(stage).is_ok()
                {
                    removed.store(true, Ordering::Release);
                }
            }
        }
        Sha256Integrity.digest(key, value, expires_unix_ms, created_unix_ms)
    }
}

fn normal_integrity() -> Arc<dyn IntegrityProvider> {
    Arc::new(FixtureIntegrity {
        action: IntegrityAction::Normal,
    })
}

fn disk_config(
    root: impl Into<PathBuf>,
    disk_budget: Arc<TierBudget>,
    memory_budget: Arc<TierBudget>,
    integrity: Arc<dyn IntegrityProvider>,
) -> DiskStoreConfig {
    let mut config = DiskStoreConfig::new(root, disk_budget, memory_budget);
    config.max_reconcile_files = 64;
    config.max_reconcile_bytes = 2 * 1024 * 1024;
    config.max_value_bytes = 512 * 1024;
    config.integrity = integrity;
    config
}

fn record_bytes(key: &[u8], value: &[u8]) -> usize {
    RECORD_HEADER_BYTES + key.len() + value.len()
}

fn charged_bytes(budget: &TierBudget) -> usize {
    budget.byte_limit().saturating_sub(budget.available_bytes())
}

fn object_dir(root: &Path) -> PathBuf {
    root.join("mesh-cache-v1").join("objects")
}

fn first_stage_path(object_dir: &Path) -> Option<PathBuf> {
    fs::read_dir(object_dir)
        .ok()?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .find(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("stage-") && name.ends_with(".tmp"))
        })
}

fn count_stage_files(object_dir: &Path) -> usize {
    fs::read_dir(object_dir).map_or(0, |entries| {
        entries
            .filter_map(Result::ok)
            .filter(|entry| {
                entry
                    .file_name()
                    .to_str()
                    .is_some_and(|name| name.starts_with("stage-") && name.ends_with(".tmp"))
            })
            .count()
    })
}

fn count_all_stage_files(root: &Path) -> usize {
    let Ok(entries) = fs::read_dir(root) else {
        return 0;
    };
    entries
        .filter_map(Result::ok)
        .map(|entry| {
            if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                count_all_stage_files(&entry.path())
            } else {
                usize::from(
                    entry
                        .file_name()
                        .to_str()
                        .is_some_and(|name| name.starts_with("stage-") && name.ends_with(".tmp")),
                )
            }
        })
        .sum()
}

async fn wait_until(mut ready: impl FnMut() -> bool) -> bool {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        if ready() {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::task::yield_now().await;
    }
}

fn checkout_revision() -> String {
    command_version("git", &["rev-parse", "HEAD"])
}

fn command_version(command: &str, args: &[&str]) -> String {
    Command::new(command)
        .args(args)
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .ok()
        .filter(|output| output.status.success())
        .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_owned())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "unknown".to_owned())
}
