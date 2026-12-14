//! Test a public certificate handoff while the old worker still owns the
//! session. Only the Electron fixture ever receives the new private key.

use std::{
    fs,
    path::{Path, PathBuf},
    time::Duration,
};

use chrono::Utc;
use serde_json::{Value, json};
use tokio::time::{sleep, timeout};
use tunnel_catalog::{Catalog, CatalogFixture, RedisCatalog};
use tunnel_test_harness::{CertificateProfile, FixtureTopology, Validity};
use uuid::Uuid;

use super::{Deployment, Electron, FixtureFiles, Gate, SERVERS, STEP, fail, require};

pub(super) struct Replacement {
    pub(super) trigger: PathBuf,
    previous: Uuid,
}

impl Replacement {
    pub(super) fn prepare(
        records: &CatalogFixture,
        topology: &FixtureTopology,
        files: &FixtureFiles,
    ) -> Gate<Self> {
        let previous = records
            .credentials
            .iter()
            .find(|c| c.device_id == topology.devices_a[0].id)
            .ok_or("missing predecessor")?
            .credential_id;
        let trigger = files
            .state_path()
            .map_err(|error| error.to_string())?
            .with_file_name("renew.json");
        Ok(Self { trigger, previous })
    }
}

impl Deployment {
    pub(super) async fn verify_replacement(
        &self,
        catalog: &RedisCatalog,
        electron: &mut Electron,
        work: &Path,
        ready: &Value,
    ) -> Gate {
        let text = |error: tunnel_test_harness::HarnessError| error.to_string();
        let mut next = self.topology.devices_a[0].clone();
        let old_spki = next.certificate.spki_fingerprint_sha256().map_err(text)?;
        let mut profile = CertificateProfile::device(next.tenant_id, next.id);
        profile.validity = Validity::for_duration(time::Duration::days(2));
        next.certificate = self.pki.issue(profile).map_err(text)?;
        let spki = next.certificate.spki_fingerprint_sha256().map_err(text)?;
        let untrusted = self
            .pki
            .issue_device_signed_by_peer_ca(next.tenant_id, next.id)
            .map_err(text)?;
        let id = Uuid::new_v4();
        let deadline = Utc::now() + chrono::Duration::seconds(12);
        let record = json!({
            "update": {
                "tenantId": next.tenant_id, "ownerUserId": self.topology.owner_a.id,
                "deviceId": next.id, "previousCredentialId": self.replacement.previous,
                "credentialId": id, "certificatePem": next.certificate.certificate_pem,
                "overlapUntil": deadline,
            },
            "spki": spki, "untrusted": untrusted.certificate_pem,
        });
        let pending = self
            ._files
            .write("renew.pending", record.to_string().as_bytes())
            .map_err(text)?;
        fs::rename(pending, &self.replacement.trigger).map_err(|e| e.to_string())?;
        timeout(STEP, async {
            loop {
                let output = self.servers[0].process.stdout();
                let log = String::from_utf8_lossy(&output);
                if log.contains("e1-credential-accepted") {
                    return Ok(());
                }
                if log.contains("e1-credential-refused") {
                    return fail("trusted credential registration refused");
                }
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .map_err(|_| "Node credential registration timed out")??;
        // resolve_device translates Redis time into the caller's clock and
        // subtracts any dispatch latency. The durable microsecond value is
        // asserted by redis_credential_rotation. This read must still admit
        // the original credential and must grant no time past the cutoff.
        let before = Utc::now();
        let old_identity = catalog
            .resolve_device(&old_spki, before)
            .await
            .map_err(|e| e.to_string())?;
        require(
            old_identity.is_some_and(|identity| {
                identity.credential_id == self.replacement.previous
                    && identity.expires_at > before
                    && identity.expires_at <= deadline
            }),
            "wrong overlap deadline",
        )?;
        self.wait_echo(0).await?;
        // The new control socket goes to the other host. Discover ownership
        // afresh when admitting a filesystem upgrade.
        self.next_backend
            .store(1, std::sync::atomic::Ordering::Relaxed);
        let fresh = electron.replace(work, &next).await?;
        require(
            fresh["sessionId"].is_string()
                && fresh["sessionId"] != ready["sessionId"]
                && fresh["epoch"]
                    .as_u64()
                    .zip(ready["epoch"].as_u64())
                    .is_some_and(|(a, b)| a > b),
            "credential switch did not establish a new epoch",
        )?;
        if let Ok(remaining) = (deadline - Utc::now()).to_std() {
            sleep(remaining + Duration::from_millis(100)).await;
        }
        require(
            catalog
                .resolve_device(&old_spki, Utc::now())
                .await
                .map_err(|e| e.to_string())?
                .is_none(),
            "predecessor still authorized after the overlap",
        )?;
        let active = catalog
            .resolve_device(&spki, Utc::now())
            .await
            .map_err(|e| e.to_string())?;
        require(
            active.is_some_and(|identity| {
                identity.device_id == next.id && identity.credential_id == id
            }),
            "replacement is not active on the original device",
        )?;
        for index in 0..SERVERS.len() {
            self.wait_echo(index).await?;
        }
        eprintln!(
            "e1-samples: Electron replaced its worker on a fresh epoch, old key retired, grants intact"
        );
        Ok(())
    }
}
