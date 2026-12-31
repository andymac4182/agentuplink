//! Inputs for the opt-in native TLS Redis Cluster acceptance fixture.
//!
//! The Python driver owns the loopback Redis processes and synthetic PKI.
//! This module reads only their bounded file paths and builds the same typed
//! TLS and partition inputs used by embedded test callers.

use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

use tunnel_catalog::{RedisClusterConfig, RedisTlsOptions};

use crate::{HarnessError, Result};

const MAX_PEM_BYTES: u64 = 1024 * 1024;

/// A local acceptance profile. It contains test-only synthetic credentials;
/// `RedisTlsOptions` redacts their bytes from `Debug`.
#[derive(Clone, Debug)]
pub struct RedisClusterLocalProfile {
    pub cluster: RedisClusterConfig,
    pub tls: RedisTlsOptions,
}

/// Load the opt-in native fixture profile from environment variables.
///
/// With no partition variable, no Redis Cluster files are read and the
/// ordinary standalone harness is unchanged. The profile is enabled by
/// `TUNNEL_TEST_REDIS_CLUSTER_PARTITION` and requires explicit host allowlist,
/// root CA, and (optionally paired) client identity paths.
pub fn profile_from_env() -> Result<Option<RedisClusterLocalProfile>> {
    let partition = std::env::var("TUNNEL_TEST_REDIS_CLUSTER_PARTITION").ok();
    let Some(partition) = partition else {
        return Ok(None);
    };
    if partition.trim().is_empty() {
        return Err(HarnessError::InvalidInput(
            "Redis Cluster fixture partition is empty".to_owned(),
        ));
    }

    let allowed_hosts = required_env("TUNNEL_TEST_REDIS_CLUSTER_ALLOWED_HOSTS")?
        .split(',')
        .map(str::trim)
        .filter(|host| !host.is_empty())
        .map(str::to_owned)
        .collect::<Vec<_>>();
    if allowed_hosts.is_empty() {
        return Err(HarnessError::InvalidInput(
            "Redis Cluster fixture host allowlist is empty".to_owned(),
        ));
    }

    let root_path = PathBuf::from(required_env("TUNNEL_TEST_REDIS_TLS_ROOT_CA_PATH")?);
    let root = read_pem(&root_path, false)?;
    let cert_path = std::env::var_os("TUNNEL_TEST_REDIS_TLS_CLIENT_CERT_PATH").map(PathBuf::from);
    let key_path = std::env::var_os("TUNNEL_TEST_REDIS_TLS_CLIENT_KEY_PATH").map(PathBuf::from);
    let tls = match (cert_path, key_path) {
        (Some(cert_path), Some(key_path)) => RedisTlsOptions::with_root_cert_pem(root)
            .with_client_identity_pem(read_pem(&cert_path, false)?, read_pem(&key_path, true)?),
        (None, None) => RedisTlsOptions::with_root_cert_pem(root),
        _ => {
            return Err(HarnessError::InvalidInput(
                "Redis Cluster client certificate and key must be paired".to_owned(),
            ));
        }
    };

    Ok(Some(RedisClusterLocalProfile {
        cluster: RedisClusterConfig {
            partition,
            allowed_hosts,
        },
        tls,
    }))
}

fn required_env(name: &'static str) -> Result<String> {
    std::env::var(name).map_err(|_| {
        HarnessError::InvalidInput(format!(
            "{name} is required with TUNNEL_TEST_REDIS_CLUSTER_PARTITION"
        ))
    })
}

fn read_pem(path: &Path, private_key: bool) -> Result<Vec<u8>> {
    let metadata = fs::symlink_metadata(path).map_err(|_| {
        HarnessError::InvalidInput("Redis Cluster fixture PEM file is unavailable".to_owned())
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_file() || metadata.len() > MAX_PEM_BYTES {
        return Err(HarnessError::InvalidInput(
            "Redis Cluster fixture PEM file is not a bounded regular file".to_owned(),
        ));
    }
    #[cfg(unix)]
    if private_key && metadata.permissions().mode() & 0o077 != 0 {
        return Err(HarnessError::InvalidInput(
            "Redis Cluster fixture client key must be owner-only".to_owned(),
        ));
    }
    fs::read(path).map_err(HarnessError::Io)
}
