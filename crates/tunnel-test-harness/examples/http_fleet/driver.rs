use std::{
    fs,
    io::{BufRead, Read, Write},
    path::PathBuf,
    sync::Arc,
    time::Instant,
};

use chrono::Utc;
use serde::Deserialize;
use serde_json::json;
use tunnel_catalog::{AuthenticatedConsumer, Catalog, RedisCatalog, RedisTlsOptions};
use tunnel_test_harness::FixturePki;
use uuid::Uuid;

#[path = "provision.rs"]
mod provision;
#[path = "routes.rs"]
mod routes;
#[path = "sessions.rs"]
mod sessions;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    tenant_id: Uuid,
    user_id: Uuid,
    service_id: Uuid,
    group_id: Uuid,
    probe_ids: [Uuid; 4],
    probe_group: Uuid,
    registered: usize,
    connected: usize,
    port: u16,
    origin_port: u16,
    redis_port: u16,
    namespace: String,
    incarnation: String,
    concurrency: usize,
    per_second: usize,
    observe: bool,
    // Only the optional offline check needs the expected IDs of both CLI exits.
    route_pair: Option<[Uuid; 2]>,
    #[serde(skip)]
    ca: PathBuf,
}

struct Profile {
    device_id: Uuid,
    tenant_id: Uuid,
    service_id: Uuid,
    certificate: PathBuf,
    key: PathBuf,
    ca: PathBuf,
    port: u16,
    origin_port: u16,
    host_header: &'static str,
}

const INVALID: &str = "invalid local fixture";
const INPUT: &str = "missing or invalid worker command";
const IO_ERROR: &str = "worker pipe closed";
const CATALOG: &str = "local authority check failed";

impl Config {
    fn validate(&self) -> Result<(), &'static str> {
        let namespace = self
            .namespace
            .strip_prefix("test-http-fleet-")
            .ok_or(INVALID)?;
        if namespace.len() != 32
            || !namespace.bytes().all(|b| b.is_ascii_hexdigit())
            || self.incarnation != format!("fleet-{namespace}")
            || [self.service_id, self.tenant_id, self.user_id, self.group_id]
                .iter()
                .any(Uuid::is_nil)
            || self.probe_group.is_nil()
            || self.probe_group == self.group_id
            || self.probe_ids.iter().enumerate().any(|(index, probe_id)| {
                probe_id.is_nil() || self.probe_ids[..index].contains(probe_id)
            })
            || self.route_pair.is_some_and(|[a, b]| {
                a == b
                    || [a, b]
                        .iter()
                        .any(|id| id.is_nil() || self.probe_ids.contains(id))
            })
            || self.port == 0
            || self.origin_port == 0
            || self.redis_port == 0
            || self.registered > 24_998
            || self.connected > self.registered
            || self.connected == 0
            || !(1..=256).contains(&self.concurrency)
            || !(1..=1_000).contains(&self.per_second)
        {
            return Err(INVALID);
        }
        Ok(())
    }

    async fn catalog(&self) -> Result<RedisCatalog, &'static str> {
        let tls = RedisTlsOptions::with_root_cert_pem(
            fs::read("relay/redis/redis-ca.pem").map_err(|_| INVALID)?,
        )
        .with_client_identity_pem(
            fs::read("relay/redis/redis-client-cert.pem").map_err(|_| INVALID)?,
            fs::read("relay/redis/redis-client-key.pem").map_err(|_| INVALID)?,
        );
        RedisCatalog::connect_with_tls_and_deployment_incarnation(
            &format!("rediss://127.0.0.1:{}/0", self.redis_port),
            &self.namespace,
            &self.incarnation,
            tls,
        )
        .await
        .map_err(|_| CATALOG)
    }

    async fn check_group(&self, catalog: &RedisCatalog) -> Result<(), &'static str> {
        let caller = AuthenticatedConsumer {
            tenant_id: self.tenant_id,
            principal_id: self.user_id,
        };
        let pair = catalog
            .exit_group_candidates(&caller, self.service_id, self.group_id, Utc::now())
            .await
            .map_err(|_| CATALOG)?;
        let id = self.group_id.to_string();
        if pair.len() != 2
            || pair[0].device_id == pair[1].device_id
            || !pair.iter().all(|d| {
                d.active
                    && d.tenant_id == self.tenant_id
                    && d.services.iter().any(|s| {
                        s.service_id == self.service_id
                            && s.device_id == d.device_id
                            && s.capabilities
                                .get("exit_node_group_id")
                                .and_then(|v| v.as_str())
                                == Some(id.as_str())
                    })
            })
        {
            return Err("unexpected group membership");
        }
        Ok(())
    }

    #[cfg(test)]
    fn for_test() -> Self {
        let tenant_id = Uuid::new_v4();
        let user_id = Uuid::new_v4();
        let service_id = Uuid::new_v4();
        let group_id = Uuid::new_v4();
        let probe_ids = std::array::from_fn(|_| Uuid::new_v4());
        let probe_group = Uuid::new_v4();
        let namespace = "0123456789abcdef0123456789abcdef".to_owned();
        Self {
            tenant_id,
            user_id,
            service_id,
            group_id,
            probe_ids,
            probe_group,
            registered: 8,
            connected: 8,
            port: 1,
            origin_port: 2,
            redis_port: 3,
            namespace: format!("test-http-fleet-{namespace}"),
            incarnation: format!("fleet-{namespace}"),
            concurrency: 1,
            per_second: 1,
            observe: false,
            route_pair: None,
            ca: PathBuf::new(),
        }
    }
}

fn read_line(input: &mut impl BufRead) -> Result<String, &'static str> {
    let mut line = String::new();
    if input.take(4096).read_line(&mut line).is_err() || !line.ends_with('\n') {
        return Err(INPUT);
    }
    line.pop();
    Ok(line)
}

pub(super) fn reply(phase: &str, counters: serde_json::Value) -> Result<(), &'static str> {
    let mut out = std::io::stdout().lock();
    writeln!(out, "{}", json!({"phase":phase,"counters":counters}))
        .and_then(|()| out.flush())
        .map_err(|_| IO_ERROR)
}

/// At most 24 non-sensitive updates per phase. Each update counts
/// completed registrations or ready sessions, never attempted starts.
fn progress(stage: &'static str, completed: usize) -> Result<(), &'static str> {
    if completed.is_multiple_of(1_000) {
        reply("progress", json!({(stage):completed}))?;
    }
    Ok(())
}

// Keep the operation and a closed class. No Redis message, credential,
// raw identifier or configuration crosses the worker boundary.
#[derive(Debug, serde::Serialize)]
pub(super) struct WorkerFailure {
    reason: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    class: Option<&'static str>,
}

impl From<&'static str> for WorkerFailure {
    fn from(reason: &'static str) -> Self {
        Self {
            reason,
            class: None,
        }
    }
}

impl WorkerFailure {
    fn catalog(reason: &'static str, error: &tunnel_catalog::CatalogError) -> Self {
        use tunnel_catalog::{CatalogConnectionFailure, CatalogError, UnknownWriteCause};
        let class = match error {
            CatalogError::WriteOutcomeUnknown(UnknownWriteCause::ReplyTimeout) => {
                "write_unknown_timeout"
            }
            CatalogError::WriteOutcomeUnknown(UnknownWriteCause::ConnectionLost) => {
                "write_unknown_connection"
            }
            CatalogError::WriteOutcomeUnknown(UnknownWriteCause::InvalidReply) => {
                "write_unknown_reply"
            }
            CatalogError::NotFound => "not_found",
            CatalogError::Conflict(_) => "conflict",
            _ => CatalogConnectionFailure::classify(error).as_str(),
        };
        Self {
            reason,
            class: Some(class),
        }
    }
}

async fn verification_status(
    config: &Config,
    catalog: &RedisCatalog,
    fleet: &mut sessions::Fleet,
    mode: sessions::VerificationMode,
) -> Result<serde_json::Value, &'static str> {
    let start = Instant::now();
    config.check_group(catalog).await?;
    let leases = fleet.verify_leases(catalog).await?;
    let (mut status, rotated_since_verification) = fleet.snapshot_for_verification(mode)?;
    status["leases"] = leases;
    status["rotatedSinceVerification"] = json!(rotated_since_verification);
    status["verificationMs"] = json!(start.elapsed().as_millis());
    Ok(status)
}

pub(super) async fn run() -> Result<(), WorkerFailure> {
    // The entry future runs on the orchestrator thread. Tokio's worker
    // threads continue servicing the SDK sessions while stdin is idle.
    let mut input = std::io::BufReader::new(std::io::stdin());
    let mut config: Config = serde_json::from_str(&read_line(&mut input)?).map_err(|_| INVALID)?;
    config.validate()?;
    config.ca = PathBuf::from("device/credentials/relay-server-ca.pem");
    let catalog = Arc::new(config.catalog().await?);
    config.check_group(&catalog).await?;
    let started = Instant::now();
    let pki = Arc::new(FixturePki::new().map_err(|_| "fixture PKI unavailable")?);
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open("idle-fleet-ca.pem")
        .and_then(|mut f| f.write_all(pki.device_ca.certificate_pem.as_bytes()))
        .map_err(|_| INVALID)?;
    let directory = tempfile::tempdir_in(".").map_err(|_| INVALID)?;
    let provision::Provisioned {
        profiles,
        pages,
        routes,
    } = provision::provision(catalog.clone(), pki, &config, directory.path()).await?;
    if profiles.len() != config.connected {
        return Err("incomplete provisioning".into());
    }
    config.check_group(&catalog).await?;
    let provision_ms = started.elapsed().as_millis();
    reply(
        "provisioned",
        json!({"registered":config.registered,"pages":pages,"elapsedMs":provision_ms}),
    )?;
    if config.observe {
        if read_line(&mut input)? != "observe" {
            return Err(INPUT.into());
        }
        let started = Instant::now();
        let observation = (*catalog)
            .clone()
            .with_fleet_recovery()
            .observe_durable_catalog()
            .await
            .map_err(|_| "fleet recovery observation failed")?;
        reply(
            "observed",
            json!({
                "keys":observation.key_count(),
                "bytes":observation.byte_count(),
                "elapsedMs":started.elapsed().as_millis()
            }),
        )?;
    }
    if let Some(routes) = routes {
        // The parent may rebuild the index after registration. Read it only
        // after that barrier, and release expectations before opening sockets.
        if read_line(&mut input)? != "check-routes" {
            return Err(INPUT.into());
        }
        let counts = routes.verify(&catalog, &config).await?;
        reply("routes", counts)?;
    }
    if read_line(&mut input)? != "connect" {
        return Err(INPUT.into());
    }
    let started = Instant::now();
    let mut fleet = sessions::connect(profiles, config.concurrency, config.per_second).await?;
    // Every connector pinned its credentials. Rotation must work after
    // deleting the temporary leaf/key files, including the last cohort.
    directory
        .close()
        .map_err(|_| "private profile cleanup failed")?;
    let serving = async {
        let mut status = fleet.snapshot()?;
        status["elapsedMs"] = json!(started.elapsed().as_millis());
        reply("connected", status)?;
        loop {
            match read_line(&mut input)?.as_str() {
                "snapshot" => reply("snapshot", fleet.snapshot()?)?,
                request @ ("verify" | "checkpoint") => {
                    let mode = if request == "verify" {
                        sessions::VerificationMode::Advance
                    } else {
                        sessions::VerificationMode::Peek
                    };
                    reply(
                        "verified",
                        verification_status(&config, &catalog, &mut fleet, mode).await?,
                    )?;
                }
                "stop" => return Ok(()),
                _ => return Err(INPUT),
            }
        }
    }
    .await;
    let drain = Instant::now();
    let stopped = fleet.stop().await;
    serving?;
    stopped?;
    reply("stopped", json!({"elapsedMs":drain.elapsed().as_millis()}))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_failures_never_include_backend_text_and_keep_unknown_writes_distinct() {
        use tunnel_catalog::{CatalogError, UnknownWriteCause};
        for (err, class) in [
            (
                CatalogError::Serialization("diagnostic details".into()),
                "invalid_reply",
            ),
            (CatalogError::Conflict("diagnostic details"), "conflict"),
            (
                CatalogError::WriteOutcomeUnknown(UnknownWriteCause::ReplyTimeout),
                "write_unknown_timeout",
            ),
            (
                CatalogError::WriteOutcomeUnknown(UnknownWriteCause::ConnectionLost),
                "write_unknown_connection",
            ),
            (
                CatalogError::WriteOutcomeUnknown(UnknownWriteCause::InvalidReply),
                "write_unknown_reply",
            ),
        ] {
            assert_eq!(
                json!(WorkerFailure::catalog(CATALOG, &err)),
                json!({"reason":CATALOG, "class":class})
            );
        }
        assert_eq!(json!(WorkerFailure::from(INPUT)), json!({"reason":INPUT}));
    }

    #[test]
    fn route_pair_requires_two_distinct_cli_exits() {
        let mut config = Config::for_test();
        let a = Uuid::new_v4();
        for b in [a, Uuid::nil(), config.probe_ids[0]] {
            config.route_pair = Some([a, b]);
            assert_eq!(config.validate(), Err(INVALID));
        }
        config.route_pair = Some([a, Uuid::new_v4()]);
        assert!(config.validate().is_ok());
    }

    #[test]
    fn probe_layout_validation_accepts_distinct_non_primary_values() {
        assert!(Config::for_test().validate().is_ok());
    }

    #[test]
    fn probe_layout_validation_rejects_nil_duplicate_and_primary_group() {
        let mut nil = Config::for_test();
        nil.probe_ids[0] = Uuid::nil();
        assert_eq!(nil.validate(), Err(INVALID));

        let mut duplicate = Config::for_test();
        duplicate.probe_ids[1] = duplicate.probe_ids[0];
        assert_eq!(duplicate.validate(), Err(INVALID));

        let mut primary = Config::for_test();
        primary.probe_group = primary.group_id;
        assert_eq!(primary.validate(), Err(INVALID));
    }
}
