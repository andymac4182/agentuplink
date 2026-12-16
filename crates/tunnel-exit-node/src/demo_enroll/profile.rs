//! One private profile with exactly one synthetic loopback HTTP export.

use super::{api, roots};
use std::{
    fs::{self, DirBuilder, OpenOptions, Permissions},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};
use tunnel_exit_node::{ConnectConfig, DeviceKeyPolicy, credentials};

const INVALID: &str = "Expected an unchanged, private HTTP demo profile.";
const ENDPOINT: &str = "/v1/tunnel/control";

pub(super) fn policy_name(policy: DeviceKeyPolicy) -> &'static str {
    match policy {
        DeviceKeyPolicy::PreferHardware => "prefer-hardware",
        DeviceKeyPolicy::RequireHardware => "require-hardware",
        DeviceKeyPolicy::Software => "software",
    }
}

fn document(
    device: &str,
    service: &str,
    edge: &str,
    port: u16,
    policy: DeviceKeyPolicy,
) -> Result<String, &'static str> {
    // Validate every interpolated field even on resume, before parsing any
    // caller-supplied TOML as a runnable profile.
    if !api::valid_uuid(device)
        || !api::valid_uuid(service)
        || !api::valid_edge(edge)
        || port < 1024
    {
        return Err(INVALID);
    }
    let policy = policy_name(policy);
    Ok(format!(
        r#"device_id = "{device}"
relay_url = "wss://{edge}{ENDPOINT}"

[connection]
transport = "websocket"
device_auth = "mtls"

[credentials]
key_policy = "{policy}"
client_certificate = "credentials/device-cert-chain.pem"
client_key = "credentials/device-key.pem"
server_ca = "credentials/viewer-server-roots.pem"

[supervisor]
ipc_path = "s.sock"

[exports."{service}"]
type = "http-forward"

[exports."{service}".proxy]
upstream = "http://127.0.0.1:{port}"
"#
    ))
}

pub(super) fn create_dir(path: &Path) -> Result<PathBuf, &'static str> {
    let create = |p: &Path| {
        DirBuilder::new()
            .mode(0o700)
            .create(p)
            .map_err(|_| "Choose a new profile directory inside a writable folder.")
    };
    create(path)?;
    create(&path.join("credentials"))?;
    path.canonicalize().map_err(|_| INVALID)
}

fn private(path: &Path, dir: bool) -> Result<u64, &'static str> {
    let meta = path.symlink_metadata().map_err(|_| INVALID)?;
    if !(if dir { meta.is_dir() } else { meta.is_file() })
        || meta.uid() != rustix::process::geteuid().as_raw()
        || meta.mode() & 0o077 != 0
    {
        return Err(INVALID);
    }
    Ok(meta.len())
}

fn read(path: &Path, max: u64) -> Result<String, &'static str> {
    if private(path, false)? > max {
        return Err(INVALID);
    }
    let mut bytes = String::new();
    let n = OpenOptions::new()
        .read(true)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(path)
        .map_err(|_| INVALID)?
        .take(max + 1)
        .read_to_string(&mut bytes)
        .map_err(|_| INVALID)?;
    if n as u64 > max {
        return Err(INVALID);
    }
    Ok(bytes)
}

fn save(path: &Path, data: &str) -> Result<(), &'static str> {
    let mut file = OpenOptions::new()
        .write(true)
        .mode(0o600)
        .create_new(true)
        .open(path)
        .map_err(|_| "Could not create a new private demo file.")?;
    file.write_all(data.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|_| "Could not save the demo profile.")
}

pub(super) fn create(
    root: &Path,
    claim: &api::Claim,
    port: u16,
    policy: DeviceKeyPolicy,
    trusted_roots: &str,
) -> Result<ConnectConfig, &'static str> {
    let toml = document(&claim.device, &claim.service, &claim.edge, port, policy)?;
    let config = ConnectConfig::parse(&toml)
        .map_err(|_| INVALID)?
        .resolve_relative_to(root);
    save(&root.join("client.toml"), &toml)?;
    save(&config.credentials.server_ca, trusted_roots)?;
    Ok(config)
}

pub(super) fn create_request(
    root: &Path,
    config: &ConnectConfig,
) -> Result<(String, bool), &'static str> {
    let path = root.join("credentials/device.csr");
    let output = credentials::create_cloudfront_csr(config, &path)
        .map_err(|_| "Could not create the device key. Check the selected storage policy and permissions before requesting a new invitation.")?;
    fs::set_permissions(&path, Permissions::from_mode(0o600)).map_err(|_| INVALID)?;
    Ok((read(&path, 3072)?, output.hardware_backed))
}

pub(super) fn import(root: &Path, config: &ConnectConfig, pem: &str) -> Result<(), &'static str> {
    let incoming = root.join("credentials/.issued.pem");
    save(&incoming, pem)?;
    let result = credentials::import_certificate(config, &incoming, &config.credentials.server_ca);
    fs::remove_file(&incoming).map_err(|_| INVALID)?;
    let installed =
        result.map_err(|_| "The issued certificate did not validate for this device.")?;
    fs::set_permissions(&installed.certificate_path, Permissions::from_mode(0o600))
        .map_err(|_| INVALID)
}

pub(super) fn resume(root: &Path) -> Result<(ConnectConfig, u16), &'static str> {
    private(root, true)?;
    private(&root.join("credentials"), true)?;
    let text = read(&root.join("client.toml"), 8192)?;
    let cfg = ConnectConfig::parse(&text).map_err(|_| INVALID)?;
    let edge = cfg
        .relay_url
        .strip_prefix("wss://")
        .and_then(|url| url.strip_suffix(ENDPOINT))
        .ok_or(INVALID)?;
    let (service, export) = cfg.exports.first_key_value().ok_or(INVALID)?;
    let port = export
        .proxy
        .as_ref()
        .and_then(|p| p.upstream.strip_prefix("http://127.0.0.1:"))
        .and_then(|p| p.parse::<u16>().ok())
        .ok_or(INVALID)?;
    // Never turn a changed profile into a general-purpose export on resume.
    if document(
        &cfg.device_id,
        service,
        edge,
        port,
        cfg.credentials.key_policy,
    )? != text
    {
        return Err(INVALID);
    }
    let config = cfg.resolve_relative_to(&root.canonicalize().map_err(|_| INVALID)?);
    let creds = &config.credentials;
    for path in [&creds.client_certificate, &creds.client_key] {
        if !(1..=262144).contains(&private(path, false)?) {
            return Err(INVALID);
        }
    }
    if read(&creds.server_ca, 32768)? != roots::viewer_roots()? {
        return Err(INVALID);
    }
    Ok((config, port))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    const DEVICE: &str = "12345678-1234-4567-8123-0123456789ab";
    const SERVICE: &str = "abcdef01-2345-4789-8abc-123456789abc";
    const EDGE: &str = "dexample.cloudfront.net";

    #[test]
    fn only_one_unchanged_local_status_export_can_resume() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = create_dir(&tmp.path().join("a demo")).unwrap();
        assert!(create_dir(&dir).is_err());
        let text = document(
            DEVICE,
            SERVICE,
            EDGE,
            19485,
            DeviceKeyPolicy::PreferHardware,
        )
        .unwrap();
        let path = dir.join("client.toml");
        save(&path, &text).unwrap();
        assert!(save(&path, &text).is_err());
        let cfg = ConnectConfig::load(&path)
            .unwrap()
            .resolve_relative_to(&dir);
        let creds = &cfg.credentials;
        save(&creds.client_key, "placeholder").unwrap();
        save(&creds.client_certificate, "placeholder").unwrap();
        let roots = roots::viewer_roots().unwrap();
        save(&creds.server_ca, &roots).unwrap();
        assert_eq!(resume(&dir).unwrap(), (cfg.clone(), 19485));
        for changed in [
            text.replace("127.0.0.1", "localhost"),
            text.replace("19485", "80"),
            text.replace(EDGE, "example.org"),
            text.replace("credentials/device-key.pem", "../key"),
            text.replace("websocket", "masque"),
            format!("{text}\n[exports.extra]\ntype = \"echo\"\n"),
        ] {
            fs::write(&path, changed).unwrap();
            assert!(resume(&dir).is_err());
        }
        fs::write(&path, text).unwrap();
        fs::write(&creds.server_ca, "other roots").unwrap();
        assert!(resume(&dir).is_err());
        fs::write(&creds.server_ca, roots).unwrap();
        fs::set_permissions(&creds.client_key, Permissions::from_mode(0o644)).unwrap();
        assert!(resume(&dir).is_err());
        fs::remove_file(&creds.client_key).unwrap();
        symlink(&creds.client_certificate, &creds.client_key).unwrap();
        assert!(resume(&dir).is_err());
    }
}
