//! Narrow measurements that use the admission budget installed on the real
//! `PeerClient` and the `PeerConnectionHandle` returned by that client.

use std::{collections::HashMap, sync::Arc, time::Duration};

use mesh_test_support::measurement::{LogicalOperation, OperationOutcome};
use mesh_transport::{
    admission::{AdmissionBudgetDirectory, AdmissionLimits, ResourceUsage, ScopeUsage},
    isolation::{ClassUsage, IsolationLimits, IsolationUsage},
};
use tunnel_transport::{PeerAdmissionDirectory, PeerCarrier};

use crate::load::{ENVELOPE, MAX_MEASURED_CALLERS};
use crate::{Error, Options};

pub(super) const PEER_ID: &str = "mesh-bench-peer";
const MAX_STREAMS: u64 = 4_096;
const MAX_QUEUE_SLOTS: u64 = 65_536;
const MAX_WORKERS: u64 = 32;
const MAX_PHASE_SECONDS: u64 = 300;
const MAX_PAUSE_MS: u64 = 59_999;
const MAX_MATCH_BYTES: usize = 64;
const PEER_MEASURE_KEY: &str = "peer-measure";

#[derive(Clone, Copy)]
pub(super) struct Settings {
    pub(super) isolation: bool,
    pub(super) limits: AdmissionLimits,
    pub(super) classes: IsolationLimits,
}

impl Settings {
    pub(super) fn from_options(
        options: &Options,
        phases: &[String],
    ) -> Result<Option<Self>, Error> {
        match options.0.get(PEER_MEASURE_KEY).map(String::as_str) {
            None | Some("0") => return Ok(None),
            Some("1") => {}
            Some(_) => return Err("--peer-measure must be 0 or 1".into()),
        }

        if number(options, "measure")? != 1 {
            return Err("--peer-measure requires --measure 1".into());
        }
        if !matches!(options.text("mode", "h3").as_str(), "http2" | "h3") {
            return Err("--peer-measure requires --mode http2 or --mode h3".into());
        }
        if options.text("adapter", "relay") != "relay" {
            return Err("--peer-measure uses the production relay peer adapter".into());
        }
        if number(options, "conns")? != 1 {
            return Err("--peer-measure requires --conns 1".into());
        }
        let peers = options.text("peer", "");
        if peers.parse::<std::net::SocketAddr>().is_err() {
            return Err("--peer-measure requires exactly one --peer address".into());
        }
        let workers = number(options, "workers")?;
        if !(1..=MAX_WORKERS).contains(&workers) {
            return Err(
                format!("--workers must be in 1..={MAX_WORKERS} for --peer-measure").into(),
            );
        }

        let isolation = match options.0.get("isolation").map(String::as_str) {
            Some("0") => false,
            Some("1") => true,
            _ => return Err("--isolation must be 0 or 1".into()),
        };
        let streams = bounded_positive(options, "streams", MAX_STREAMS)?;
        let rpc_slots = bounded_positive(options, "rpc-slots", MAX_STREAMS)?;
        let bulk_slots = bounded_positive(options, "bulk-slots", MAX_STREAMS)?;
        let queue_slots = bounded_positive(options, "queue-slots", MAX_QUEUE_SLOTS)?;
        if rpc_slots.checked_add(bulk_slots) != Some(streams) {
            return Err("--rpc-slots + --bulk-slots must equal --streams".into());
        }
        let connection_bytes = number(options, "conn-window")?;
        let defaults = tunnel_transport::PeerTransportLimits::default();
        let default_bytes = defaults.max_connection_body_bytes as u64;
        let minimum_bytes = defaults.max_stream_body_bytes as u64;
        if !(minimum_bytes..=default_bytes).contains(&connection_bytes) {
            return Err(format!(
                "--conn-window must be between {minimum_bytes} and {default_bytes} bytes \
                 for --peer-measure"
            )
            .into());
        }

        validate_phase(isolation, phases, minimum_bytes)?;
        let limits = AdmissionLimits::new(
            1,
            usize::try_from(streams)?,
            usize::try_from(queue_slots)?,
            usize::try_from(connection_bytes)?,
        );
        let classes =
            IsolationLimits::new(usize::try_from(rpc_slots)?, usize::try_from(bulk_slots)?);
        Ok(Some(Self {
            isolation,
            limits,
            classes,
        }))
    }

    pub(super) fn directory(self) -> Result<Arc<PeerAdmissionDirectory>, Error> {
        Ok(Arc::new(AdmissionBudgetDirectory::new(
            self.limits,
            self.limits,
            1,
        )?))
    }
}

fn number(options: &Options, key: &str) -> Result<u64, Error> {
    options
        .0
        .get(key)
        .ok_or_else(|| format!("--peer-measure requires explicit --{key}"))?
        .parse()
        .map_err(|_| format!("--{key} must be a number for --peer-measure").into())
}

fn bounded_positive(options: &Options, key: &str, maximum: u64) -> Result<u64, Error> {
    let value = number(options, key)?;
    if !(1..=maximum).contains(&value) {
        return Err(format!("--{key} must be in 1..={maximum} for --peer-measure").into());
    }
    Ok(value)
}

fn validate_phase(isolation: bool, phases: &[String], body_limit: u64) -> Result<(), Error> {
    if phases.len() != 1 {
        return Err("--peer-measure requires exactly one --phase per process".into());
    }
    let mut kinds = [false; 2];
    let mut common: Option<(u64, u64, u64, String, String, u32)> = None;
    let mut callers = 0_u64;
    for load in phases[0].split('+') {
        let mut pieces = load.split(',');
        let name = pieces.next().unwrap_or_default();
        let values = phase_values(pieces)?;
        let index = match name {
            "call" if !kinds[0] => {
                kinds[0] = true;
                0
            }
            "bulk" if !kinds[1] => {
                kinds[1] = true;
                1
            }
            _ => return Err("--peer-measure accepts one call load, one bulk load, or both".into()),
        };
        let allowed = |key: &str| match index {
            0 => matches!(
                key,
                "c" | "in"
                    | "out"
                    | "wait"
                    | "dur"
                    | "warm"
                    | "min-samples"
                    | "match"
                    | "variant"
                    | "repeat"
            ),
            _ => matches!(
                key,
                "k" | "dir"
                    | "bytes"
                    | "pause-ms"
                    | "dur"
                    | "warm"
                    | "min-samples"
                    | "match"
                    | "variant"
                    | "repeat"
            ),
        };
        if values.keys().any(|key| !allowed(key)) {
            return Err(format!("--peer-measure does not accept extra {name} options").into());
        }
        let duration = required_number(&values, "dur")?;
        let warmup = required_number(&values, "warm")?;
        let minimum_samples = required_number(&values, "min-samples")?;
        let repeat = u32::try_from(required_number(&values, "repeat")?)?;
        let match_id = required_text(&values, "match")?;
        if match_id.is_empty()
            || match_id.len() > MAX_MATCH_BYTES
            || !match_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_.:".contains(&byte))
        {
            return Err("--match must be 1 to 64 ASCII letters, digits, or -_.:".into());
        }
        let variant = required_text(&values, "variant")?.to_owned();
        let expected_variant = if isolation { "isolated" } else { "unisolated" };
        if variant != expected_variant {
            return Err(format!(
                "--variant must be {expected_variant} for this --isolation setting"
            )
            .into());
        }
        if !(1..=MAX_PHASE_SECONDS).contains(&duration)
            || warmup != 0
            || !(1..=mesh_test_support::measurement::MAX_MEASUREMENT_OPERATIONS)
                .contains(&minimum_samples)
        {
            return Err(
                "--peer-measure requires 1..=300 duration seconds, warm=0, and \
                 a minimum sample count within the recorder capacity"
                    .into(),
            );
        }
        let values_for_pair = (
            duration,
            warmup,
            minimum_samples,
            match_id.to_owned(),
            variant,
            repeat,
        );
        if common
            .as_ref()
            .is_some_and(|previous| previous != &values_for_pair)
        {
            return Err("mixed peer-measure loads must share duration and match settings".into());
        }
        common = Some(values_for_pair);

        if index == 0 {
            let count = required_positive(&values, "c")?;
            if required_number(&values, "wait")? != 1 {
                return Err("measured peer RPC calls require wait=1".into());
            }
            let input = required_number(&values, "in")?;
            let output = required_number(&values, "out")?;
            if input == 0 || output == 0 {
                return Err("measured peer RPC calls require positive in and out bytes".into());
            }
            if input.saturating_add(ENVELOPE as u64) > body_limit || output > body_limit {
                return Err(
                    format!("RPC body exceeds the per-stream body limit of {body_limit}").into(),
                );
            }
            callers = callers
                .checked_add(count)
                .ok_or("peer caller count overflow")?;
        } else {
            let count = required_positive(&values, "k")?;
            let size = required_positive(&values, "bytes")?;
            let pause = required_number(&values, "pause-ms")?;
            if pause > MAX_PAUSE_MS
                || (values.get("dir").map(String::as_str) == Some("up") && pause != 0)
            {
                return Err(
                    "bulk pause must be 0 for uploads and below 60000 ms for downloads".into(),
                );
            }
            match values.get("dir").map(String::as_str) {
                Some("up" | "down") => {}
                _ => return Err("measured peer bulk requires dir=up or dir=down".into()),
            }
            let upload = values["dir"] == "up";
            let overhead = if upload { ENVELOPE as u64 } else { 0 };
            if size.saturating_add(overhead) > body_limit {
                return Err(
                    format!("bulk bytes exceed the per-stream body limit of {body_limit}").into(),
                );
            }
            callers = callers
                .checked_add(count)
                .ok_or("peer caller count overflow")?;
        }
    }
    if callers == 0 || callers > MAX_MEASURED_CALLERS {
        return Err(format!("peer load concurrency must be in 1..={MAX_MEASURED_CALLERS}").into());
    }
    Ok(())
}

fn phase_values<'a>(
    pieces: impl Iterator<Item = &'a str>,
) -> Result<HashMap<String, String>, Error> {
    let mut values = HashMap::new();
    for piece in pieces {
        let (key, value) = piece
            .split_once('=')
            .ok_or("peer-measure phase options must use key=value")?;
        if key.is_empty()
            || value.is_empty()
            || values.insert(key.to_owned(), value.to_owned()).is_some()
        {
            return Err("peer-measure phase options must be nonempty and unique".into());
        }
    }
    Ok(values)
}

fn required_text<'a>(values: &'a HashMap<String, String>, key: &str) -> Result<&'a str, Error> {
    values
        .get(key)
        .map(String::as_str)
        .ok_or_else(|| format!("--peer-measure phase requires {key}=...").into())
}

fn required_number(values: &HashMap<String, String>, key: &str) -> Result<u64, Error> {
    required_text(values, key)?
        .parse()
        .map_err(|_| format!("peer-measure phase {key} must be a number").into())
}

fn required_positive(values: &HashMap<String, String>, key: &str) -> Result<u64, Error> {
    let value = required_number(values, key)?;
    if value == 0 {
        return Err(format!("peer-measure phase {key} must be positive").into());
    }
    Ok(value)
}

pub(super) struct Snapshot {
    pub(super) carrier: PeerCarrier,
    pub(super) pool_links: usize,
    pub(super) isolation: Option<IsolationUsage>,
    pub(super) scope: ScopeUsage,
    pub(super) overlapped_operations: usize,
}

impl Snapshot {
    pub(super) fn json(&self) -> String {
        let mut json = format!(
            ",\"peer_admission\":{{\"carrier\":\"{}\",\"pool_links\":{},\
             \"isolation\":{},\"overlapped_operations\":{}",
            self.carrier,
            self.pool_links,
            u8::from(self.isolation.is_some()),
            self.overlapped_operations,
        );
        json.push(',');
        json.push_str(&resource_json("connections", self.scope.connections));
        json.push(',');
        json.push_str(&resource_json("active_streams", self.scope.active_streams));
        json.push(',');
        json.push_str(&resource_json("queued_work", self.scope.queued_work));
        json.push(',');
        json.push_str(&resource_json("charged_bytes", self.scope.charged_bytes));
        if let Some(isolation) = self.isolation {
            json.push_str(&format!(
                ",\"rpc_queue\":{},\"bulk_queue\":{}",
                class_json(isolation.rpc),
                class_json(isolation.bulk),
            ));
        }
        json.push('}');
        json
    }
}

fn resource_json(name: &str, usage: ResourceUsage) -> String {
    format!(
        "\"{name}\":{{\"used\":{},\"high_water\":{},\"limit\":{},\"refusals\":{}}}",
        usage.used, usage.high_water, usage.maximum, usage.limit_hits
    )
}

fn class_json(usage: ClassUsage) -> String {
    format!(
        "{{\"active\":{},\"active_high_water\":{},\"queued\":{},\
         \"queued_high_water\":{},\"saturation_count\":{},\
         \"queue_refusal_count\":{},\"admission_refusal_count\":{},\
         \"deadline_count\":{},\"cancellation_count\":{},\
         \"queue_delay_total_us\":{},\"queue_delay_max_us\":{}}}",
        usage.active,
        usage.active_high_water,
        usage.queued,
        usage.queued_high_water,
        usage.saturation_count,
        usage.queue_refusal_count,
        usage.admission_refusal_count,
        usage.deadline_count,
        usage.cancellation_count,
        usage.total_queue_delay.as_micros(),
        usage.max_queue_delay.as_micros(),
    )
}

pub(super) fn load_queue_json(
    operations: &[LogicalOperation],
    refusals: u64,
    timeouts: u64,
) -> String {
    let mut samples = 0;
    let mut total = Duration::ZERO;
    let mut maximum = Duration::ZERO;
    let mut verified = 0;
    for operation in operations {
        if let Some(wait) = operation.queue_delay {
            samples += 1;
            total += wait;
            maximum = maximum.max(wait);
        }
        if operation.outcome == OperationOutcome::Verified {
            verified += 1;
        }
    }
    format!(
        ",\"refusals\":{refusals},\"timeouts\":{timeouts},\"peer_open_wait_samples\":{},\
         \"peer_open_wait_total_ms\":{:.6},\"peer_open_wait_max_ms\":{:.6},\
         \"verified_operations\":{verified}",
        samples,
        total.as_secs_f64() * 1000.0,
        maximum.as_secs_f64() * 1000.0,
    )
}

#[cfg(test)]
mod tests;
