#![forbid(unsafe_code)]

use mesh_transport::{http2, pool::PoolError};
use serde_json::{Value, json};
use std::{fmt, process::ExitCode, time::Duration};
use tokio::time::timeout;

const SCHEMA: &str = "mesh-gateway-http2.v1";
const SUITE_TIMEOUT: Duration = Duration::from_secs(30);
const DIAL_TIMEOUT: Duration = Duration::from_secs(3);
const BLACKHOLE_TIMEOUT: Duration = Duration::from_millis(350);
const SIBLING_LIMIT: Duration = Duration::from_secs(1);
const MAX_STREAMS: usize = 16;
const REQUIRED_CASES: &[&str] = &[
    "direct_h2_baseline",
    "pooled_http2_adapter",
    "blackhole_isolation",
    "pin_rotation_overlap",
    "pin_withdrawal",
    "cancelled_bulk_backpressure",
    "healthy_sibling_latency",
    "possible_dispatch_no_replay",
    "rollback_to_direct",
];

type FixtureResult<T> = Result<T, FixtureError>;

#[derive(Debug)]
enum FixtureError {
    Pool(PoolError),
    Adapter(http2::Error),
    DirectH2,
    Io,
    Code(&'static str),
}

impl From<PoolError> for FixtureError {
    fn from(error: PoolError) -> Self {
        Self::Pool(error)
    }
}

impl From<http2::Error> for FixtureError {
    fn from(error: http2::Error) -> Self {
        Self::Adapter(error)
    }
}

impl From<std::io::Error> for FixtureError {
    fn from(_: std::io::Error) -> Self {
        Self::Io
    }
}

impl fmt::Display for FixtureError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let code = match self {
            Self::Pool(PoolError::Timeout) | Self::Adapter(http2::Error::Timeout) => "timeout",
            Self::Pool(PoolError::Capacity) => "pool_capacity",
            Self::Pool(PoolError::Cancelled) => "pool_cancelled",
            Self::Pool(PoolError::LinkClosed) => "link_closed",
            Self::Pool(PoolError::InvalidLimits) => "pool_limits",
            Self::Adapter(_) => "adapter_transport",
            Self::DirectH2 => "direct_http2",
            Self::Io => "loopback_io",
            Self::Code(code) => code,
        };
        formatter.write_str(code)
    }
}

impl std::error::Error for FixtureError {}

macro_rules! ensure {
    ($condition:expr, $code:expr) => {
        if !$condition {
            return Err(FixtureError::Code($code));
        }
    };
}

mod adapter;
mod servers;
mod suite;
mod tls;

struct Report {
    revision: String,
    checks: Vec<Value>,
    failure: Option<String>,
}

fn record(report: &mut Report, case: &'static str, observation: Value) {
    report
        .checks
        .push(json!({"case": case, "passed": true, "observation": observation}));
}

fn missing_cases(report: &Report) -> Vec<&'static str> {
    REQUIRED_CASES
        .iter()
        .copied()
        .filter(|required| {
            !report
                .checks
                .iter()
                .any(|check| check.get("case").and_then(Value::as_str) == Some(required))
        })
        .collect()
}

fn finish_report(report: &Report) -> ExitCode {
    let missing = missing_cases(report);
    let passed = report.failure.is_none() && missing.is_empty();
    let output = json!({
        "schema": SCHEMA,
        "status": if passed { "passed" } else { "failed" },
        "revision": report.revision,
        "manifest_profile": {
            "mesh_transport_default_features": false,
            "mesh_transport_features": ["http2"],
            "cache_dependency_declared": false,
            "resolved_graph_verified": false
        },
        "required_cases": REQUIRED_CASES,
        "checks": report.checks,
        "missing_cases": missing,
        "error_code": report.failure,
        "payloads_emitted": false
    });
    println!("{}", serde_json::to_string(&output).unwrap_or_else(|_| "{\"schema\":\"mesh-gateway-http2.v1\",\"status\":\"failed\",\"error_code\":\"json_encode\"}".to_owned()));
    if passed {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn parse_revision() -> Result<String, &'static str> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.len() != 2 || args[0] != "--revision" {
        return Err("usage: mesh-gateway-http2 --revision <full-40-character-sha>");
    }
    let revision = args[1].to_ascii_lowercase();
    if revision.len() != 40 || !revision.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("revision_must_be_full_sha");
    }
    Ok(revision)
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> ExitCode {
    let revision = match parse_revision() {
        Ok(revision) => revision,
        Err(error) => {
            let report = Report {
                revision: "unavailable".to_owned(),
                checks: Vec::new(),
                failure: Some(error.to_owned()),
            };
            return finish_report(&report);
        }
    };
    let mut report = Report {
        revision,
        checks: Vec::new(),
        failure: None,
    };
    match timeout(SUITE_TIMEOUT, suite::run(&mut report)).await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => report.failure = Some(error.to_string()),
        Err(_) => report.failure = Some("suite_timeout".to_owned()),
    }
    finish_report(&report)
}
