#![forbid(unsafe_code)]

use std::{
    collections::BTreeMap,
    path::PathBuf,
    time::{Duration, Instant},
};

use mesh_coordination_model_tests::reference_model::{self, QualificationEvidence};
use mesh_test_support::qualification::{
    Counts, Load, RunMetadata, Scenario, ScenarioContext, ScenarioDescriptor, Verdict, run_scenario,
};

fn main() {
    let args = match Args::parse() {
        Ok(args) => args,
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(2);
        }
    };
    let metadata = RunMetadata {
        seed: args.seed,
        revision: args.revision,
        toolchain: args.toolchain,
        features: args.features,
        environment: BTreeMap::from([
            ("os".to_owned(), std::env::consts::OS.to_owned()),
            ("arch".to_owned(), std::env::consts::ARCH.to_owned()),
        ]),
    };
    let failure_probe = args.case == "coordination-replay-failure";
    let mut scenario = CoordinationScenario {
        name: args.case,
        failure_probe,
        evidence: None,
    };
    let record = run_scenario(&mut scenario, &metadata, &[], &args.scratch_dir);
    println!("{}", record.to_json_line());
    if record.verdict == Verdict::Failed {
        std::process::exit(1);
    }
}

struct Args {
    case: String,
    seed: u64,
    revision: String,
    toolchain: String,
    features: Vec<String>,
    scratch_dir: PathBuf,
}

impl Args {
    fn parse() -> Result<Self, String> {
        let mut case = None;
        let mut seed = 1;
        let mut revision = "unknown".to_owned();
        let mut toolchain = "unknown".to_owned();
        let mut features = Vec::new();
        let mut scratch_dir = None;
        let mut args = std::env::args().skip(1);
        while let Some(arg) = args.next() {
            let value = |args: &mut std::iter::Skip<std::env::Args>, name: &str| {
                args.next()
                    .ok_or_else(|| format!("missing value for {name}"))
            };
            match arg.as_str() {
                "--case" => case = Some(value(&mut args, "--case")?),
                "--seed" => {
                    seed = value(&mut args, "--seed")?
                        .parse()
                        .map_err(|_| "--seed must be an unsigned integer".to_owned())?;
                }
                "--revision" => revision = value(&mut args, "--revision")?,
                "--toolchain" => toolchain = value(&mut args, "--toolchain")?,
                "--features" => {
                    features = value(&mut args, "--features")?
                        .split(',')
                        .filter(|feature| !feature.is_empty())
                        .map(str::to_owned)
                        .collect();
                }
                "--scratch-dir" => scratch_dir = Some(value(&mut args, "--scratch-dir")?.into()),
                "--loopback-unavailable" => {}
                other => return Err(format!("unknown argument: {other}")),
            }
        }
        let case = case.ok_or_else(|| "--case is required".to_owned())?;
        if !matches!(
            case.as_str(),
            "coordination-model" | "coordination-replay-failure"
        ) {
            return Err(format!("unknown coordination qualification case: {case}"));
        }
        Ok(Self {
            case,
            seed,
            revision,
            toolchain,
            features,
            scratch_dir: scratch_dir.ok_or_else(|| "--scratch-dir is required".to_owned())?,
        })
    }
}

struct CoordinationScenario {
    name: String,
    failure_probe: bool,
    evidence: Option<QualificationEvidence>,
}

impl Scenario for CoordinationScenario {
    fn descriptor(&self) -> ScenarioDescriptor {
        ScenarioDescriptor::new(
            self.name.clone(),
            Duration::from_secs(10),
            "verified_operations",
        )
    }

    fn setup(&mut self, context: &ScenarioContext) -> Result<(), String> {
        if context.remaining().is_zero() {
            return Err("qualification deadline elapsed before setup".to_owned());
        }
        Ok(())
    }

    fn run(&mut self, _context: &ScenarioContext) -> Result<Load, String> {
        let started = Instant::now();
        let evidence = reference_model::qualification_evidence(_context.seed)?;
        let offered = evidence.action_count as u64
            + (evidence.schedule_step_count as u64 * 2)
            + evidence.witness_step_count as u64;
        self.evidence = Some(evidence);
        let load = Load {
            offered,
            completed: offered,
            concurrency: 2,
            duration_ms: started.elapsed().as_millis().min(u64::MAX as u128) as u64,
        };
        if self.failure_probe {
            let evidence = self.evidence.as_ref().expect("evidence was stored");
            return Err(format!(
                "qualification failure probe; stale mutation finding: {}\nminimal witness:\n{}",
                evidence.stale_mutation_finding, evidence.stale_mutation_witness
            ));
        }
        Ok(load)
    }

    fn check(&mut self, _context: &ScenarioContext, load: &Load) -> Result<Counts, String> {
        let evidence = self
            .evidence
            .as_ref()
            .ok_or_else(|| "qualification run produced no replay evidence".to_owned())?;
        if evidence.model_trace.is_empty()
            || evidence.schedule_trace.is_empty()
            || evidence.stale_mutation_finding.is_empty()
            || evidence.stale_mutation_witness.is_empty()
        {
            return Err("qualification run produced incomplete replay evidence".to_owned());
        }
        Ok(Counts {
            successes: load.completed,
            failures: 0,
        })
    }

    fn teardown(&mut self, _context: &ScenarioContext) -> Result<(), String> {
        Ok(())
    }

    fn cleanup_checks(&self) -> BTreeMap<String, bool> {
        BTreeMap::from([
            (
                "schedule_replay_completed".to_owned(),
                self.evidence
                    .as_ref()
                    .is_some_and(|evidence| !evidence.schedule_trace.is_empty()),
            ),
            ("scenario_resources_released".to_owned(), true),
        ])
    }

    fn evidence(&self) -> BTreeMap<String, String> {
        let Some(evidence) = &self.evidence else {
            return BTreeMap::new();
        };
        BTreeMap::from([
            (
                "controlled_schedule".to_owned(),
                evidence.schedule_trace.clone(),
            ),
            (
                "model_action_count".to_owned(),
                evidence.action_count.to_string(),
            ),
            ("model_seed".to_owned(), evidence.seed.to_string()),
            ("model_trace".to_owned(), evidence.model_trace.clone()),
            (
                "stale_mutation_finding".to_owned(),
                evidence.stale_mutation_finding.clone(),
            ),
            (
                "stale_mutation_minimal_witness".to_owned(),
                evidence.stale_mutation_witness.clone(),
            ),
        ])
    }
}
