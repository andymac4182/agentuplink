//! Broker-file source for short-lived gateway WebSocket credentials.

#[cfg(unix)]
use std::time::{Duration, UNIX_EPOCH};
use std::{fmt, path::PathBuf};

#[cfg(any(unix, test))]
use serde::Deserialize;
#[cfg(unix)]
use tokio::io::AsyncReadExt;
use tunnel_exit_core::gateway_credential::{
    GatewayCredential, GatewayCredentialError, GatewayCredentialFuture, GatewayCredentialProvider,
    GatewayHandshakeRequest,
};

#[cfg(unix)]
const MAX_BROKER_FILE_BYTES: usize = 8 * 1024;

/// Reads a broker-managed, owner-only JSON file afresh for each handshake.
///
/// The broker should write a new file beside the old one and atomically
/// rename it into place. The client retains no credential between handshakes.
pub struct FileGatewayCredentialProvider {
    path: PathBuf,
}

impl FileGatewayCredentialProvider {
    /// Create a source for an absolute path. The file itself must be a
    /// regular file readable only by its owner (for example mode `0600`).
    /// This source requires Unix file permissions. Use a host-provided
    /// credential source on other platforms.
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    async fn issue_file(
        &self,
        expected_origin: &str,
    ) -> Result<GatewayCredential, GatewayCredentialError> {
        if !self.path.is_absolute() {
            return Err(GatewayCredentialError::Invalid);
        }
        #[cfg(unix)]
        {
            self.issue_unix(expected_origin).await
        }
        #[cfg(not(unix))]
        {
            let _ = expected_origin;
            Err(GatewayCredentialError::Invalid)
        }
    }

    #[cfg(unix)]
    async fn issue_unix(
        &self,
        expected_origin: &str,
    ) -> Result<GatewayCredential, GatewayCredentialError> {
        let before = tokio::fs::symlink_metadata(&self.path)
            .await
            .map_err(|_| GatewayCredentialError::Unavailable)?;
        if !owner_only(&before) {
            return Err(GatewayCredentialError::Invalid);
        }
        let mut options = tokio::fs::OpenOptions::new();
        options.read(true).custom_flags(
            (rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::NONBLOCK
                | rustix::fs::OFlags::CLOEXEC)
                .bits() as i32,
        );
        let file = options
            .open(&self.path)
            .await
            .map_err(|_| GatewayCredentialError::Unavailable)?;
        let opened = file
            .metadata()
            .await
            .map_err(|_| GatewayCredentialError::Unavailable)?;
        let after = tokio::fs::symlink_metadata(&self.path)
            .await
            .map_err(|_| GatewayCredentialError::Unavailable)?;
        if !same_owner_only_file(&before, &opened, &after) {
            return Err(GatewayCredentialError::Invalid);
        }

        let mut bytes = Vec::with_capacity(MAX_BROKER_FILE_BYTES);
        let mut bounded = file.take((MAX_BROKER_FILE_BYTES + 1) as u64);
        bounded
            .read_to_end(&mut bytes)
            .await
            .map_err(|_| GatewayCredentialError::Unavailable)?;
        if bytes.len() > MAX_BROKER_FILE_BYTES {
            return Err(GatewayCredentialError::Invalid);
        }
        let broker_value: BrokerValue =
            serde_json::from_slice(&bytes).map_err(|_| GatewayCredentialError::Invalid)?;
        if broker_value.origin != expected_origin {
            return Err(GatewayCredentialError::Invalid);
        }
        let expires_at = UNIX_EPOCH
            .checked_add(Duration::from_secs(broker_value.expires_at_unix_seconds))
            .ok_or(GatewayCredentialError::Invalid)?;
        GatewayCredential::new(broker_value.value, expires_at)
    }
}

impl fmt::Debug for FileGatewayCredentialProvider {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("FileGatewayCredentialProvider")
            .field("configured", &true)
            .finish_non_exhaustive()
    }
}

impl GatewayCredentialProvider for FileGatewayCredentialProvider {
    fn issue(&self, request: GatewayHandshakeRequest) -> GatewayCredentialFuture<'_> {
        let expected_origin = request.origin().to_owned();
        Box::pin(async move { self.issue_file(&expected_origin).await })
    }
}

#[cfg(any(unix, test))]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BrokerValue {
    origin: String,
    value: String,
    expires_at_unix_seconds: u64,
}

#[cfg(unix)]
pub(crate) fn owner_only(metadata: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    let mode = metadata.mode();
    metadata.is_file()
        && metadata.uid() == rustix::process::geteuid().as_raw()
        && mode & 0o177 == 0
        && mode & 0o400 != 0
        && mode & 0o7000 == 0
}

/// Compare both no-follow path lookups with the open descriptor. A symlink
/// is never a regular file, even when its target has the right permissions.
#[cfg(unix)]
pub(crate) fn same_owner_only_file(
    before: &std::fs::Metadata,
    opened: &std::fs::Metadata,
    after: &std::fs::Metadata,
) -> bool {
    use std::os::unix::fs::MetadataExt;
    owner_only(opened)
        && [before, after].into_iter().all(|entry| {
            owner_only(entry) && entry.dev() == opened.dev() && entry.ino() == opened.ino()
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        time::{SystemTime, UNIX_EPOCH},
    };
    #[cfg(unix)]
    use tunnel_exit_core::gateway_credential::GATEWAY_CREDENTIAL_HEADER;
    use tunnel_exit_core::gateway_credential::GatewaySocketRole;

    #[test]
    fn documented_broker_targets_the_example_profile() {
        let profile: toml::Value = toml::from_str(include_str!("../../../examples/m1-client.toml"))
            .expect("example exit profile");
        let relay = url::Url::parse(profile["relay_url"].as_str().expect("relay URL"))
            .expect("example relay URL");
        let (_, sample) = include_str!("../../../docs/gateway-credentials.md")
            .split_once("```json")
            .expect("broker file example");
        let (json, _) = sample
            .split_once("```")
            .expect("end of broker file example");
        let broker: BrokerValue = serde_json::from_str(json).expect("strict broker file");
        assert_eq!(broker.origin, relay.origin().ascii_serialization());
        assert_eq!(relay.path(), "/v1/tunnel/control");
        assert!(!broker.value.is_empty());
        assert!(broker.expires_at_unix_seconds > 0);
    }

    fn request() -> GatewayHandshakeRequest {
        request_for("wss://gateway.example.test")
    }

    fn request_for(origin: &str) -> GatewayHandshakeRequest {
        GatewayHandshakeRequest::new(
            origin.to_owned(),
            "/v1/device/control".to_owned(),
            GatewaySocketRole::Control,
        )
    }

    #[cfg(not(unix))]
    #[tokio::test]
    async fn broker_file_refuses_platforms_without_unix_permissions() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("gateway.json");
        let expires = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_secs()
            + 60;
        let broker = serde_json::json!({
            "origin": request().origin(),
            "value": "Bearer synthetic-token",
            "expires_at_unix_seconds": expires,
        });
        fs::write(&path, serde_json::to_vec(&broker).expect("broker JSON")).expect("broker file");
        assert_eq!(
            FileGatewayCredentialProvider::new(path)
                .issue(request())
                .await
                .unwrap_err(),
            GatewayCredentialError::Invalid
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn broker_file_is_read_again_for_each_handshake_and_never_debugged() {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("gateway.json");
        let expires = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_secs()
            + 60;
        fs::write(
            &path,
            format!(
                r#"{{"origin":"wss://gateway.example.test","value":"Bearer first-synthetic-token","expires_at_unix_seconds":{expires}}}"#
            ),
        )
        .expect("first broker value");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("owner-only mode");
        let provider = FileGatewayCredentialProvider::new(&path);
        let first = provider.issue(request()).await.expect("first issue");
        assert!(format!("{provider:?}").contains("configured: true"));
        assert!(format!("{first:?}").contains("[redacted]"));
        assert!(!format!("{first:?}").contains("first-synthetic-token"));

        let next_path = directory.path().join("gateway.next.json");
        fs::write(
            &next_path,
            format!(
                r#"{{"origin":"wss://gateway.example.test","value":"Bearer second-synthetic-token","expires_at_unix_seconds":{expires}}}"#
            ),
        )
        .expect("replacement broker value");
        fs::set_permissions(&next_path, fs::Permissions::from_mode(0o600))
            .expect("replacement owner-only mode");
        fs::rename(&next_path, &path).expect("atomic broker replacement");
        let second = provider.issue(request()).await.expect("second issue");
        assert!(format!("{second:?}").contains("[redacted]"));
        assert_eq!(
            GATEWAY_CREDENTIAL_HEADER,
            "x-agent-uplink-gateway-credential"
        );
        assert_eq!(
            provider
                .issue(request_for("wss://other.example.test"))
                .await
                .unwrap_err(),
            GatewayCredentialError::Invalid,
            "a broker file for one origin cannot be reused after a profile change"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn broker_rejects_shared_permissions_duplicate_fields_and_unknown_fields() {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("gateway.json");
        let expires = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_secs()
            + 60;
        let provider = FileGatewayCredentialProvider::new(&path);
        fs::write(
            &path,
            format!(r#"{{"origin":"wss://gateway.example.test","value":"synthetic","expires_at_unix_seconds":{expires}}}"#),
        )
        .expect("broker value");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).expect("shared mode");
        assert_eq!(
            provider.issue(request()).await.unwrap_err(),
            GatewayCredentialError::Invalid
        );

        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("owner-only mode");
        fs::write(
            &path,
            format!(r#"{{"origin":"wss://gateway.example.test","value":"first","value":"second","expires_at_unix_seconds":{expires}}}"#),
        )
        .expect("duplicate field");
        assert_eq!(
            provider.issue(request()).await.unwrap_err(),
            GatewayCredentialError::Invalid
        );
        fs::write(
            &path,
            format!(
                r#"{{"origin":"wss://gateway.example.test","value":"synthetic","expires_at_unix_seconds":{expires},"token":"other"}}"#
            ),
        )
        .expect("ambiguous field");
        assert_eq!(
            provider.issue(request()).await.unwrap_err(),
            GatewayCredentialError::Invalid
        );

        let link = directory.path().join("gateway-link.json");
        std::os::unix::fs::symlink(&path, &link).expect("broker symlink");
        assert_eq!(
            FileGatewayCredentialProvider::new(link)
                .issue(request())
                .await
                .unwrap_err(),
            GatewayCredentialError::Invalid
        );
    }
}
