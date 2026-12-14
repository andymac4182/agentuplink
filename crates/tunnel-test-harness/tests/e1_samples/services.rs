//! Additional services on the same installed Electron client. Each backing
//! executable is a repository fixture and each workspace is disposable.

use std::{
    env, fs,
    path::{Path, PathBuf},
    time::Duration,
};

use serde_json::json;
use tokio::{process::Command, time::timeout};
use tunnel_catalog::{CatalogFixture, GrantSpec};
use tunnel_test_harness::FixtureTopology;
use uuid::Uuid;

use super::{Gate, PREFIX, built, require, toml_path};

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
    ) -> Gate {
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
        require(
            result.stdout == b"sample services ok\n",
            "missing sample services success marker",
        )?;
        eprintln!(
            "e1-samples: MCP discovery/expiry/fresh admission, ACP HTTP versions, filesystem owner/non-owner and expiry/fresh admission verified"
        );
        Ok(())
    }
}
