//! Additional services on the same installed Electron client. Each backing
//! executable is a repository fixture and each workspace is disposable.

use std::{
    env, fs,
    path::{Path, PathBuf},
    time::Duration,
};

use serde_json::{Value, json};
use tokio::{process::Command, time::timeout};
use tunnel_catalog::{CatalogFixture, GrantSpec};
use tunnel_protocol::reset_reason::{AUTHORIZATION_EXPIRED, AUTHORIZATION_STALE};
use tunnel_test_harness::{FixtureTopology, ManagedProcess};
use uuid::Uuid;

use super::{Gate, PREFIX, built, require, toml_path};

// Only the short-lived client completes Tversion and Tattach and then waits
// without sending a read. Check its actual owner-side decision so that a
// generic 1011, an unrelated reset or a failed upgrade cannot pass as expiry.
fn verified_fs_expiry(stderr: &[u8], close: u16) -> bool {
    let mut exits = stderr
        .split(|byte| *byte == b'\n')
        .filter_map(|line| serde_json::from_slice::<Value>(line).ok())
        .filter(|entry| {
            let fields = &entry["fields"];
            fields["phase"] == "fs_pump_exit" && fields["forwarded"] == 2
        });
    let Some(entry) = exits.next() else {
        return false;
    };
    let fields = &entry["fields"];
    if exits.next().is_some() || fields["close_code"] != format!("Some({close})") {
        return false;
    }
    if fields["exit_arm"] == "grant_expired" {
        return close == 1008;
    }
    if !matches!(
        fields["exit_arm"].as_str(),
        Some("actor_cancelled" | "carrier_reset" | "carrier_fin")
    ) {
        return false;
    }
    let reason = &fields["reset_reason"];
    if reason == AUTHORIZATION_EXPIRED {
        return close == 1008;
    }
    reason == AUTHORIZATION_STALE
        && matches!(
            (fields["token_expired"].as_bool(), close),
            (Some(true), 1008) | (Some(false), 1011)
        )
}

#[test]
fn expiry_requires_a_matching_timer_or_authorization_reset() {
    let entry = |arm, reason: Option<u16>, expired, code| {
        json!({"fields": {
            "phase": "fs_pump_exit", "forwarded": 2, "exit_arm": arm,
            "reset_reason": reason, "token_expired": expired,
            "close_code": format!("Some({code})"),
        }})
        .to_string()
    };
    let valid = entry("grant_expired", None, true, 1008);
    assert!(!verified_fs_expiry(b"", 1008));
    assert!(!verified_fs_expiry(valid.as_bytes(), 1011));
    let mut other: Value = serde_json::from_str(&valid).unwrap();
    other["fields"]["forwarded"] = json!(3);
    assert!(!verified_fs_expiry(other.to_string().as_bytes(), 1008));
    for (arm, reason, expired, code, accepted) in [
        ("grant_expired", None, true, 1008, true),
        (
            "actor_cancelled",
            Some(AUTHORIZATION_EXPIRED),
            true,
            1008,
            true,
        ),
        (
            "actor_cancelled",
            Some(AUTHORIZATION_STALE),
            false,
            1011,
            true,
        ),
        ("carrier_reset", Some(AUTHORIZATION_STALE), true, 1008, true),
        (
            "carrier_reset",
            Some(AUTHORIZATION_STALE),
            true,
            1011,
            false,
        ),
        (
            "carrier_reset",
            Some(AUTHORIZATION_STALE),
            false,
            1008,
            false,
        ),
        (
            "actor_cancelled",
            Some(tunnel_protocol::reset_reason::CANCELLED),
            false,
            1011,
            false,
        ),
        ("actor_cancelled", None, false, 1011, false),
    ] {
        let evidence = entry(arm, reason, expired, code);
        assert_eq!(verified_fs_expiry(evidence.as_bytes(), code), accepted);
        let duplicate = format!("{evidence}\n{evidence}");
        assert!(!verified_fs_expiry(duplicate.as_bytes(), code));
    }
}

pub(super) struct Services {
    device: Uuid,
    mcp: Uuid,
    acp: Uuid,
    fs: Uuid,
    mcp_workspace: Option<PathBuf>,
    pub(super) fs_grant: GrantSpec,
}

impl Services {
    pub(super) fn add(topology: &FixtureTopology, fixture: &mut CatalogFixture) -> Gate<Self> {
        let device = topology.devices_a[0].id;
        let mcp = topology
            .push_http_forward_service_with_profile(
                fixture,
                device,
                "mcp-2025-11-25",
                "MCP fixture",
            )
            .map_err(|error| error.to_string())?;
        let acp = topology
            .push_http_forward_service_with_profile(fixture, device, "acp-http-v1", "ACP fixture")
            .map_err(|error| error.to_string())?;
        let sensitivity = if cfg!(target_os = "macos") {
            "insensitive-preserving"
        } else {
            "sensitive"
        };
        let fs = topology
            .push_fs_service(
                fixture,
                device,
                "Scratch",
                &["fs:connect", "fs:read", "fs:list"],
                Some(sensitivity),
                true,
            )
            .map_err(|error| error.to_string())?;
        let fs_grant = fixture
            .grants
            .iter()
            .find(|g| g.service_id == fs && g.principal_id == topology.consumers_a[0].id)
            .ok_or("missing owner-routed filesystem grant")?
            .clone();
        Ok(Self {
            fs_grant,
            device,
            mcp,
            acp,
            fs,
            mcp_workspace: None,
        })
    }

    pub(super) fn exports(&mut self, work: &Path) -> Gate<String> {
        // In particular, never expose Electron's credential or user-data
        // directory to a fixture or the consumer.
        let directory = |name: &str| -> Gate<_> {
            let path = work.join(name);
            fs::create_dir_all(&path).map_err(|error| error.to_string())?;
            Ok(path)
        };
        let root = directory("scratch")?;
        fs::write(root.join("probe.txt"), b"e1 filesystem probe").map_err(|e| e.to_string())?;
        let mcp_workspace = directory("mcp")?;
        let acp_workspace = directory("acp")?;
        self.mcp_workspace = Some(mcp_workspace.clone());
        Ok(format!(
            r#"
[exports."{mcp}"]
type = "http-forward"
[exports."{mcp}".mcp]
profile = "mcp-2025-11-25"
[exports."{mcp}".mcp.backend]
kind = "stdio"
command = {mcp_cmd}
args = ["stdio"]
workspace = {mcp_dir}
[exports."{acp}"]
type = "http-forward"
[exports."{acp}".acp]
profile = "acp-http-v1"
[exports."{acp}".acp.agent]
command = {acp_cmd}
args = ["agent"]
workspace = {acp_dir}
[exports."{fs}"]
type = "fs"
[exports."{fs}".fs]
root = {root}
capabilities = ["read", "list"]
"#,
            mcp = self.mcp,
            acp = self.acp,
            fs = self.fs,
            mcp_cmd = toml_path(&built("tunnel-mcp-fixture")?),
            acp_cmd = toml_path(&built("tunnel-acp-fixture")?),
            mcp_dir = toml_path(&mcp_workspace),
            acp_dir = toml_path(&acp_workspace),
            root = toml_path(&root),
        ))
    }

    pub(super) async fn verify(
        &self,
        ports: &[(u16, u16)],
        owner: usize,
        changed_revision: Option<u64>,
        process: &ManagedProcess,
    ) -> Gate {
        let before = process.stderr().len();
        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/e1_samples/services.cjs");
        let mcp_workspace = self
            .mcp_workspace
            .as_ref()
            .ok_or("MCP workspace was not rendered before verification")?;
        let mut command = Command::new(env::var_os("NODE_BIN").unwrap_or_else(|| "node".into()));
        command.kill_on_drop(true).arg(script).arg(
            json!({
                "base": format!("{PREFIX}/v1/devices/{}/services", self.device),
                "mcp": self.mcp, "acp": self.acp, "fs": self.fs, "ports": ports,
                "owner": owner, "changedRevision": changed_revision,
                "mcpWorkspace": mcp_workspace.display().to_string(),
            })
            .to_string(),
        );
        let result = timeout(Duration::from_secs(45), command.output())
            .await
            .map_err(|_| "sample services probe timed out")?
            .map_err(|e| e.to_string())?;
        require(
            result.status.success(),
            format!(
                "sample services: {}",
                String::from_utf8_lossy(&result.stderr)
            ),
        )?;
        let close = match result.stdout.as_slice() {
            b"sample services ok 1008\n" => 1008,
            b"sample services ok 1011\n" => 1011,
            _ => return Err("missing sample services success marker".to_owned()),
        };
        require(
            verified_fs_expiry(&process.stderr()[before..], close),
            format!("filesystem close {close} lacks matching owner expiry evidence"),
        )?;
        eprintln!(
            "e1-samples: MCP discovery/expiry/fresh admission, ACP HTTP versions, filesystem owner/non-owner and expiry/fresh admission verified (close {close})"
        );
        Ok(())
    }
}
