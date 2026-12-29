//! Small scenario and JSONL report contracts for shared-mesh qualification.
//!
//! The helper deliberately owns no product adapters. Consumers implement
//! [`Scenario`] in a test target and supply the fixtures that target can use.
//! A process supervisor should enforce the wall-clock timeout around
//! [`run_scenario`], so it can stop a blocked synchronous adapter and reap it.

use std::{
    collections::BTreeMap,
    fs,
    panic::{AssertUnwindSafe, catch_unwind},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

pub const REPORT_SCHEMA_VERSION: u32 = 1;

const MAX_EVIDENCE_FIELDS: usize = 16;
const MAX_EVIDENCE_KEY_BYTES: usize = 64;
const MAX_EVIDENCE_VALUE_BYTES: usize = 8 * 1024;
const MAX_EVIDENCE_TOTAL_BYTES: usize = 16 * 1024;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Verdict {
    Passed,
    Failed,
    Skipped,
}

impl Verdict {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Failed => "failed",
            Self::Skipped => "skipped",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FixtureRequirement {
    pub name: String,
    pub required: bool,
}

impl FixtureRequirement {
    pub fn required(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            required: true,
        }
    }

    pub fn optional(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            required: false,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FixtureAvailability {
    Available,
    Unavailable,
    Skipped,
}

impl FixtureAvailability {
    fn as_str(&self) -> &'static str {
        match self {
            Self::Available => "available",
            Self::Unavailable => "unavailable",
            Self::Skipped => "skipped",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FixtureState {
    pub name: String,
    pub availability: FixtureAvailability,
    pub reason: Option<String>,
}

impl FixtureState {
    pub fn available(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            availability: FixtureAvailability::Available,
            reason: None,
        }
    }

    pub fn unavailable(name: impl Into<String>, reason: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            availability: FixtureAvailability::Unavailable,
            reason: Some(reason.into()),
        }
    }

    pub fn skipped(name: impl Into<String>, reason: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            availability: FixtureAvailability::Skipped,
            reason: Some(reason.into()),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FixtureRecord {
    pub name: String,
    pub required: bool,
    pub status: FixtureAvailability,
    pub reason: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScenarioDescriptor {
    pub name: String,
    pub requirements: Vec<FixtureRequirement>,
    pub timeout: Duration,
    pub units: String,
}

impl ScenarioDescriptor {
    pub fn new(name: impl Into<String>, timeout: Duration, units: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            requirements: Vec::new(),
            timeout,
            units: units.into(),
        }
    }

    pub fn requires(mut self, name: impl Into<String>) -> Self {
        self.requirements.push(FixtureRequirement::required(name));
        self
    }

    pub fn optionally_uses(mut self, name: impl Into<String>) -> Self {
        self.requirements.push(FixtureRequirement::optional(name));
        self
    }
}

#[derive(Clone, Debug)]
pub struct ScenarioContext {
    pub seed: u64,
    pub deadline: Instant,
    pub scratch_dir: PathBuf,
    pub fixtures: Vec<FixtureRecord>,
}

impl ScenarioContext {
    pub fn remaining(&self) -> Duration {
        self.deadline.saturating_duration_since(Instant::now())
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Load {
    pub offered: u64,
    pub completed: u64,
    pub concurrency: u64,
    pub duration_ms: u64,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Counts {
    pub successes: u64,
    pub failures: u64,
}

/// One named fixture-backed case. Implementations belong in a consumer's
/// test target or in this crate's examples; production adapters do not belong
/// in `mesh-test-support`.
pub trait Scenario {
    fn descriptor(&self) -> ScenarioDescriptor;

    fn setup(&mut self, context: &ScenarioContext) -> Result<(), String>;

    fn run(&mut self, context: &ScenarioContext) -> Result<Load, String>;

    fn check(&mut self, context: &ScenarioContext, load: &Load) -> Result<Counts, String>;

    /// Called after every started or rejected case, including partial setup.
    /// Keep this safe to call when setup never ran.
    fn teardown(&mut self, context: &ScenarioContext) -> Result<(), String>;

    /// Extra cleanup probes, such as rebinding a socket after its listener is
    /// dropped. These are included in the JSON record after teardown.
    fn cleanup_checks(&self) -> BTreeMap<String, bool> {
        BTreeMap::new()
    }

    /// Bounded scenario-specific evidence included in the JSON record.
    ///
    /// Use this for compact replay traces and minimized witnesses. The runner
    /// rejects more than 16 fields, keys longer than 64 bytes, values longer
    /// than 8 KiB, or more than 16 KiB of combined key and value text.
    fn evidence(&self) -> BTreeMap<String, String> {
        BTreeMap::new()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RunMetadata {
    pub seed: u64,
    pub revision: String,
    pub toolchain: String,
    pub features: Vec<String>,
    pub environment: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PhaseTimings {
    pub setup_ms: u64,
    pub run_ms: u64,
    pub check_ms: u64,
    pub teardown_ms: u64,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CleanupRecord {
    pub teardown_completed: bool,
    pub scratch_removed: bool,
    pub checks: BTreeMap<String, bool>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScenarioRecord {
    pub scenario: String,
    pub seed: u64,
    pub revision: String,
    pub toolchain: String,
    pub features: Vec<String>,
    pub environment: BTreeMap<String, String>,
    pub evidence: BTreeMap<String, String>,
    pub fixtures: Vec<FixtureRecord>,
    pub load: Load,
    pub units: String,
    pub timeout_ms: u64,
    pub success_count: u64,
    pub failure_count: u64,
    pub verdict: Verdict,
    pub failure: Option<String>,
    pub phases: PhaseTimings,
    pub cleanup: CleanupRecord,
}

/// Run one scenario. `scratch_dir` must be a unique child path owned by this
/// invocation. The runner creates and removes only that exact directory.
/// The hard wall timeout belongs to a parent process supervisor; this function
/// passes a deadline to the scenario and records an overrun after a stage
/// returns.
pub fn run_scenario(
    scenario: &mut dyn Scenario,
    metadata: &RunMetadata,
    fixture_states: &[FixtureState],
    scratch_dir: &Path,
) -> ScenarioRecord {
    let descriptor = scenario.descriptor();
    let started = Instant::now();
    let deadline = started + descriptor.timeout;
    let fixtures = fixture_records(&descriptor.requirements, fixture_states);
    let mut record = ScenarioRecord {
        scenario: descriptor.name.clone(),
        seed: metadata.seed,
        revision: metadata.revision.clone(),
        toolchain: metadata.toolchain.clone(),
        features: metadata.features.clone(),
        environment: metadata.environment.clone(),
        evidence: BTreeMap::new(),
        fixtures: fixtures.clone(),
        load: Load::default(),
        units: descriptor.units.clone(),
        timeout_ms: descriptor.timeout.as_millis().min(u64::MAX as u128) as u64,
        success_count: 0,
        failure_count: 0,
        verdict: Verdict::Passed,
        failure: None,
        phases: PhaseTimings::default(),
        cleanup: CleanupRecord::default(),
    };
    let context = ScenarioContext {
        seed: metadata.seed,
        deadline,
        scratch_dir: scratch_dir.to_path_buf(),
        fixtures,
    };

    let mut errors = Vec::new();
    let descriptor_error = validate_descriptor(&descriptor);
    if let Some(error) = descriptor_error {
        errors.push(error);
    }
    let missing = record
        .fixtures
        .iter()
        .filter(|fixture| fixture.required && fixture.status != FixtureAvailability::Available)
        .map(|fixture| {
            format!(
                "{} ({})",
                fixture.name,
                fixture.reason.as_deref().unwrap_or(fixture.status.as_str())
            )
        })
        .collect::<Vec<_>>();
    if !missing.is_empty() {
        errors.push(format!(
            "required fixture unavailable: {}",
            missing.join(", ")
        ));
    }

    let mut scratch_owned = false;
    if errors.is_empty() {
        match fs::create_dir(scratch_dir) {
            Ok(()) => scratch_owned = true,
            Err(error) => errors.push(format!(
                "could not create scenario scratch directory: {error}"
            )),
        }
    }

    if errors.is_empty() {
        let phase_started = Instant::now();
        let setup = catch_phase("setup", || scenario.setup(&context));
        record.phases.setup_ms = elapsed_ms(phase_started);
        match setup {
            Ok(()) if Instant::now() <= deadline => {
                let phase_started = Instant::now();
                match catch_phase("run", || scenario.run(&context)) {
                    Ok(load) if Instant::now() <= deadline => {
                        record.load = load;
                        record.phases.run_ms = elapsed_ms(phase_started);
                        let phase_started = Instant::now();
                        match catch_phase("check", || scenario.check(&context, &record.load)) {
                            Ok(counts) => {
                                record.success_count = counts.successes;
                                record.failure_count = counts.failures;
                            }
                            Err(error) => errors.push(error),
                        }
                        record.phases.check_ms = elapsed_ms(phase_started);
                        if Instant::now() > deadline {
                            errors.push(format!(
                                "scenario exceeded {} ms limit",
                                descriptor.timeout.as_millis()
                            ));
                        }
                    }
                    Ok(_) => {
                        record.phases.run_ms = elapsed_ms(phase_started);
                        errors.push(format!(
                            "scenario exceeded {} ms limit",
                            descriptor.timeout.as_millis()
                        ));
                    }
                    Err(error) => {
                        record.phases.run_ms = elapsed_ms(phase_started);
                        errors.push(error);
                    }
                }
            }
            Ok(()) => errors.push(format!(
                "scenario exceeded {} ms limit during setup",
                descriptor.timeout.as_millis()
            )),
            Err(error) => errors.push(error),
        }
    }

    let phase_started = Instant::now();
    let teardown = catch_phase("teardown", || scenario.teardown(&context));
    record.phases.teardown_ms = elapsed_ms(phase_started);
    record.cleanup.teardown_completed = teardown.is_ok();
    if let Err(error) = teardown {
        errors.push(error);
    }
    record.cleanup.checks = scenario.cleanup_checks();
    let failed_cleanup_checks = record
        .cleanup
        .checks
        .iter()
        .filter_map(|(name, passed)| (!passed).then_some(name.as_str()))
        .collect::<Vec<_>>();
    if !failed_cleanup_checks.is_empty() {
        errors.push(format!(
            "cleanup check(s) failed: {}",
            failed_cleanup_checks.join(", ")
        ));
    }
    match catch_phase("evidence", || Ok(scenario.evidence())) {
        Ok(evidence) => match validate_evidence(evidence) {
            Ok(evidence) => record.evidence = evidence,
            Err(error) => errors.push(error),
        },
        Err(error) => errors.push(error),
    }

    if scratch_owned {
        match fs::remove_dir_all(scratch_dir) {
            Ok(()) => record.cleanup.scratch_removed = !scratch_dir.exists(),
            Err(error) => {
                errors.push(format!(
                    "could not remove scenario scratch directory: {error}"
                ));
                record.cleanup.scratch_removed = false;
            }
        }
    } else {
        record.cleanup.scratch_removed = !scratch_dir.exists();
    }

    if !errors.is_empty() {
        record.failure_count = record.failure_count.saturating_add(1);
        record.failure = Some(errors.join("; "));
    }
    if record.failure_count > 0 {
        record.verdict = Verdict::Failed;
        if record.failure.is_none() {
            record.failure = Some(format!("{} correctness failure(s)", record.failure_count));
        }
    }
    record
}

/// Run an ordered suite with one scratch directory per case.
pub fn run_suite(
    scenarios: &mut [Box<dyn Scenario>],
    metadata: &RunMetadata,
    fixture_states: &[FixtureState],
    scratch_root: &Path,
) -> Vec<ScenarioRecord> {
    scenarios
        .iter_mut()
        .enumerate()
        .map(|(index, scenario)| {
            let name = safe_component(&scenario.descriptor().name);
            let scratch_dir = scratch_root.join(format!("{index}-{name}"));
            run_scenario(scenario.as_mut(), metadata, fixture_states, &scratch_dir)
        })
        .collect()
}

pub fn suite_verdict(records: &[ScenarioRecord]) -> Verdict {
    if records
        .iter()
        .any(|record| record.verdict == Verdict::Failed)
    {
        Verdict::Failed
    } else if records
        .iter()
        .any(|record| record.verdict == Verdict::Passed)
    {
        Verdict::Passed
    } else {
        Verdict::Skipped
    }
}

impl ScenarioRecord {
    /// Stable compact JSON suitable for one line of a JSONL result file.
    pub fn to_json_line(&self) -> String {
        let features = json_array(self.features.iter().map(String::as_str));
        let environment = json_map(&self.environment);
        let evidence = json_map(&self.evidence);
        let fixtures = self
            .fixtures
            .iter()
            .map(|fixture| {
                format!(
                    "{{\"name\":{},\"required\":{},\"status\":{},\"reason\":{}}}",
                    json_string(&fixture.name),
                    fixture.required,
                    json_string(fixture.status.as_str()),
                    json_option(fixture.reason.as_deref())
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        let checks = self
            .cleanup
            .checks
            .iter()
            .map(|(key, value)| format!("{}:{value}", json_string(key)))
            .collect::<Vec<_>>()
            .join(",");
        format!(
            "{{\"schema_version\":{REPORT_SCHEMA_VERSION},\"scenario\":{},\"seed\":{},\"revision\":{},\"toolchain\":{},\"features\":{},\"environment\":{},\"evidence\":{},\"fixtures\":[{fixtures}],\"load\":{{\"offered\":{},\"completed\":{},\"concurrency\":{},\"duration_ms\":{}}},\"units\":{},\"timeout_ms\":{},\"success_count\":{},\"failure_count\":{},\"verdict\":{},\"failure\":{},\"phases_ms\":{{\"setup\":{},\"run\":{},\"check\":{},\"teardown\":{}}},\"cleanup\":{{\"teardown_completed\":{},\"scratch_removed\":{},\"checks\":{{{checks}}}}}}}",
            json_string(&self.scenario),
            self.seed,
            json_string(&self.revision),
            json_string(&self.toolchain),
            features,
            environment,
            evidence,
            self.load.offered,
            self.load.completed,
            self.load.concurrency,
            self.load.duration_ms,
            json_string(&self.units),
            self.timeout_ms,
            self.success_count,
            self.failure_count,
            json_string(self.verdict.as_str()),
            json_option(self.failure.as_deref()),
            self.phases.setup_ms,
            self.phases.run_ms,
            self.phases.check_ms,
            self.phases.teardown_ms,
            self.cleanup.teardown_completed,
            self.cleanup.scratch_removed,
        )
    }
}

fn fixture_records(
    requirements: &[FixtureRequirement],
    states: &[FixtureState],
) -> Vec<FixtureRecord> {
    requirements
        .iter()
        .map(|requirement| {
            if let Some(state) = states.iter().find(|state| state.name == requirement.name) {
                FixtureRecord {
                    name: requirement.name.clone(),
                    required: requirement.required,
                    status: state.availability.clone(),
                    reason: state.reason.clone(),
                }
            } else {
                FixtureRecord {
                    name: requirement.name.clone(),
                    required: requirement.required,
                    status: FixtureAvailability::Unavailable,
                    reason: Some("fixture state was not supplied".to_owned()),
                }
            }
        })
        .collect()
}

fn validate_evidence(
    evidence: BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>, String> {
    if evidence.len() > MAX_EVIDENCE_FIELDS {
        return Err(format!(
            "evidence has more than {MAX_EVIDENCE_FIELDS} fields"
        ));
    }
    let mut total_bytes = 0_usize;
    for (key, value) in &evidence {
        if key.is_empty()
            || key.len() > MAX_EVIDENCE_KEY_BYTES
            || !key
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        {
            return Err(format!(
                "evidence key must be a short ASCII identifier (max {MAX_EVIDENCE_KEY_BYTES} bytes)"
            ));
        }
        if value.len() > MAX_EVIDENCE_VALUE_BYTES {
            return Err(format!(
                "evidence value for {key} exceeds {MAX_EVIDENCE_VALUE_BYTES} bytes"
            ));
        }
        total_bytes = total_bytes
            .saturating_add(key.len())
            .saturating_add(value.len());
        if total_bytes > MAX_EVIDENCE_TOTAL_BYTES {
            return Err(format!(
                "combined evidence exceeds {MAX_EVIDENCE_TOTAL_BYTES} bytes"
            ));
        }
    }
    Ok(evidence)
}

fn validate_descriptor(descriptor: &ScenarioDescriptor) -> Option<String> {
    if descriptor.name.trim().is_empty() {
        return Some("scenario name is empty".to_owned());
    }
    if descriptor.units.trim().is_empty() {
        return Some("scenario units are empty".to_owned());
    }
    if descriptor.timeout.is_zero() {
        return Some("scenario timeout must be greater than zero".to_owned());
    }
    let mut names = Vec::<&str>::new();
    for requirement in &descriptor.requirements {
        if requirement.name.trim().is_empty() {
            return Some("fixture requirement name is empty".to_owned());
        }
        if names.contains(&requirement.name.as_str()) {
            return Some(format!(
                "duplicate fixture requirement: {}",
                requirement.name
            ));
        }
        names.push(&requirement.name);
    }
    None
}

fn catch_phase<T>(phase: &str, run: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
    match catch_unwind(AssertUnwindSafe(run)) {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(error)) => Err(format!("{phase} failed: {error}")),
        Err(payload) => {
            let message = payload
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| {
                    payload
                        .downcast_ref::<&str>()
                        .map(|text| (*text).to_owned())
                })
                .unwrap_or_else(|| "non-string panic payload".to_owned());
            Err(format!("{phase} panicked: {message}"))
        }
    }
}

fn elapsed_ms(started: Instant) -> u64 {
    started.elapsed().as_millis().min(u64::MAX as u128) as u64
}

fn safe_component(value: &str) -> String {
    let safe = value
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
                ch
            } else {
                '-'
            }
        })
        .collect::<String>();
    if safe.is_empty() {
        "scenario".to_owned()
    } else {
        safe
    }
}

fn json_array<'a>(values: impl Iterator<Item = &'a str>) -> String {
    format!(
        "[{}]",
        values.map(json_string).collect::<Vec<_>>().join(",")
    )
}

fn json_map(values: &BTreeMap<String, String>) -> String {
    format!(
        "{{{}}}",
        values
            .iter()
            .map(|(key, value)| format!("{}:{}", json_string(key), json_string(value)))
            .collect::<Vec<_>>()
            .join(",")
    )
}

fn json_option(value: Option<&str>) -> String {
    value.map(json_string).unwrap_or_else(|| "null".to_owned())
}

fn json_string(value: &str) -> String {
    let mut quoted = String::with_capacity(value.len() + 2);
    quoted.push('"');
    for character in value.chars() {
        match character {
            '"' => quoted.push_str("\\\""),
            '\\' => quoted.push_str("\\\\"),
            '\u{08}' => quoted.push_str("\\b"),
            '\u{0c}' => quoted.push_str("\\f"),
            '\n' => quoted.push_str("\\n"),
            '\r' => quoted.push_str("\\r"),
            '\t' => quoted.push_str("\\t"),
            character if character <= '\u{1f}' => {
                use std::fmt::Write as _;
                let _ = write!(quoted, "\\u{:04x}", character as u32);
            }
            character => quoted.push(character),
        }
    }
    quoted.push('"');
    quoted
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static NEXT_SCRATCH: AtomicUsize = AtomicUsize::new(0);

    struct ProbeScenario {
        descriptor: ScenarioDescriptor,
        setup_count: usize,
        teardown_count: usize,
        fail_run: bool,
        fail_check: bool,
        socket_check: Option<bool>,
        evidence: BTreeMap<String, String>,
    }

    impl ProbeScenario {
        fn new(name: &str) -> Self {
            Self {
                descriptor: ScenarioDescriptor::new(name, Duration::from_secs(1), "operations"),
                setup_count: 0,
                teardown_count: 0,
                fail_run: false,
                fail_check: false,
                socket_check: None,
                evidence: BTreeMap::new(),
            }
        }
    }

    impl Scenario for ProbeScenario {
        fn descriptor(&self) -> ScenarioDescriptor {
            self.descriptor.clone()
        }

        fn setup(&mut self, context: &ScenarioContext) -> Result<(), String> {
            self.setup_count += 1;
            fs::write(context.scratch_dir.join("fixture"), b"synthetic")
                .map_err(|error| error.to_string())
        }

        fn run(&mut self, _context: &ScenarioContext) -> Result<Load, String> {
            if self.fail_run {
                return Err("injected run failure".to_owned());
            }
            Ok(Load {
                offered: 3,
                completed: 3,
                concurrency: 1,
                duration_ms: 1,
            })
        }

        fn check(&mut self, _context: &ScenarioContext, _load: &Load) -> Result<Counts, String> {
            Ok(Counts {
                successes: 3,
                failures: u64::from(self.fail_check),
            })
        }

        fn teardown(&mut self, _context: &ScenarioContext) -> Result<(), String> {
            self.teardown_count += 1;
            Ok(())
        }

        fn cleanup_checks(&self) -> BTreeMap<String, bool> {
            self.socket_check.map_or_else(BTreeMap::new, |reusable| {
                BTreeMap::from([("socket_reusable".to_owned(), reusable)])
            })
        }

        fn evidence(&self) -> BTreeMap<String, String> {
            self.evidence.clone()
        }
    }

    fn metadata() -> RunMetadata {
        RunMetadata {
            seed: 7,
            revision: "abc123".to_owned(),
            toolchain: "rustc 1.95.0".to_owned(),
            features: vec!["listener".to_owned()],
            environment: BTreeMap::from([("os".to_owned(), "test".to_owned())]),
        }
    }

    fn scratch() -> PathBuf {
        std::env::temp_dir().join(format!(
            "mesh-qualification-test-{}-{}",
            std::process::id(),
            NEXT_SCRATCH.fetch_add(1, Ordering::Relaxed)
        ))
    }

    #[test]
    fn missing_required_fixture_fails_before_setup_and_still_tears_down() {
        let mut scenario = ProbeScenario::new("needs-loopback");
        scenario.descriptor = scenario.descriptor.requires("loopback_tcp");
        let scratch = scratch();
        let record = run_scenario(&mut scenario, &metadata(), &[], &scratch);
        assert_eq!(record.verdict, Verdict::Failed);
        assert_eq!(record.failure_count, 1);
        assert_eq!(scenario.setup_count, 0);
        assert_eq!(scenario.teardown_count, 1);
        assert!(!scratch.exists());
        assert_eq!(record.fixtures[0].status, FixtureAvailability::Unavailable);
    }

    #[test]
    fn unavailable_optional_fixture_is_reported_without_claiming_it_ran() {
        let mut scenario = ProbeScenario::new("optional-fixture");
        scenario.descriptor = scenario.descriptor.optionally_uses("optional_cache");
        let scratch = scratch();
        let record = run_scenario(
            &mut scenario,
            &metadata(),
            &[FixtureState::skipped("optional_cache", "not installed")],
            &scratch,
        );
        assert_eq!(record.verdict, Verdict::Passed);
        assert_eq!(record.fixtures[0].status, FixtureAvailability::Skipped);
        assert_eq!(record.fixtures[0].reason.as_deref(), Some("not installed"));
        assert!(!scratch.exists());
    }

    #[test]
    fn injected_correctness_failure_keeps_evidence_and_cleans_scratch() {
        let mut scenario = ProbeScenario::new("injected-failure");
        scenario.fail_check = true;
        let scratch = scratch();
        let record = run_scenario(&mut scenario, &metadata(), &[], &scratch);
        assert_eq!(record.verdict, Verdict::Failed);
        assert_eq!(record.success_count, 3);
        assert_eq!(record.failure_count, 1);
        assert!(record.cleanup.teardown_completed);
        assert!(record.cleanup.scratch_removed);
        assert!(!scratch.exists());
    }

    #[test]
    fn failed_cleanup_probe_fails_the_scenario_record() {
        let mut scenario = ProbeScenario::new("cleanup-probe");
        scenario.socket_check = Some(false);
        let scratch = scratch();
        let record = run_scenario(&mut scenario, &metadata(), &[], &scratch);
        assert_eq!(record.verdict, Verdict::Failed);
        assert_eq!(record.failure_count, 1);
        assert_eq!(record.cleanup.checks.get("socket_reusable"), Some(&false));
        assert!(
            record
                .failure
                .as_deref()
                .unwrap()
                .contains("socket_reusable")
        );
        assert!(!scratch.exists());
    }

    #[test]
    fn json_line_escapes_strings_and_preserves_report_fields() {
        let mut scenario = ProbeScenario::new("quoted\"name");
        let mut run = metadata();
        run.revision = "line\nslash\\quote\"".to_owned();
        let record = run_scenario(&mut scenario, &run, &[], &scratch());
        let json = record.to_json_line();
        assert!(json.contains("\\\"name"));
        assert!(json.contains("line\\nslash\\\\quote\\\""));
        assert!(json.contains("\"success_count\":3"));
        assert!(json.contains("\"verdict\":\"passed\""));
        assert!(json.contains("\"evidence\":{}"));
    }

    #[test]
    fn bounded_replay_evidence_survives_a_failed_scenario() {
        let mut scenario = ProbeScenario::new("replay-evidence");
        scenario.fail_run = true;
        scenario.evidence = BTreeMap::from([
            (
                "minimal_witness".to_owned(),
                "acquire expire replace release".to_owned(),
            ),
            (
                "stale_finding".to_owned(),
                "expected NotOwner, got Applied".to_owned(),
            ),
        ]);
        let record = run_scenario(&mut scenario, &metadata(), &[], &scratch());
        assert_eq!(record.verdict, Verdict::Failed);
        assert!(
            record
                .failure
                .as_deref()
                .unwrap()
                .contains("run failed: injected run failure")
        );
        assert_eq!(
            record.evidence.get("minimal_witness").map(String::as_str),
            Some("acquire expire replace release")
        );
        assert!(record.to_json_line().contains("\"stale_finding\":"));
    }

    #[test]
    fn oversized_replay_evidence_fails_the_scenario_record() {
        let mut scenario = ProbeScenario::new("oversized-evidence");
        scenario
            .evidence
            .insert("trace".to_owned(), "x".repeat(MAX_EVIDENCE_VALUE_BYTES + 1));
        let record = run_scenario(&mut scenario, &metadata(), &[], &scratch());
        assert_eq!(record.verdict, Verdict::Failed);
        assert!(
            record
                .failure
                .as_deref()
                .unwrap()
                .contains("evidence value for trace exceeds")
        );
        assert!(record.evidence.is_empty());
    }

    #[test]
    fn suite_verdict_fails_if_any_required_case_failed() {
        let passed = ProbeScenario::new("passed");
        let mut failed = ProbeScenario::new("failed");
        failed.fail_check = true;
        let root = scratch();
        fs::create_dir(&root).unwrap();
        let records = run_suite(
            &mut [Box::new(passed), Box::new(failed)],
            &metadata(),
            &[],
            &root,
        );
        fs::remove_dir_all(root).unwrap();
        assert_eq!(suite_verdict(&records), Verdict::Failed);
    }
}
